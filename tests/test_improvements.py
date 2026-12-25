"""Tests for SSH diagnostics, certificate expiry/renewal, backup pruning, PC events, and modular helpers."""
from contextlib import ExitStack
from pathlib import Path
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import access
import enrollment
import orbit
import receiver
import ssh_fix
import supervisor
import updates


class ImprovementsTest(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.home=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ,HOME=str(self.home)))
        self.data=self.home/'server'
        self.base=self.home/'opt'
        stack.enter_context(patch.object(orbit,'DATA',self.data))
        stack.enter_context(patch.object(updates,'BASE',self.base))
        stack.enter_context(patch.object(updates,'CACHE',self.base/'updates'))
        orbit.init()
        self.pub=enrollment.public(access.generate(self.data,[]))

    def test_ssh_diagnostics_and_wake(self):
        self.home.chmod(0o775)
        diag=ssh_fix.diagnostics()
        self.assertIn('home_modes',diag.split(','))
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,site) VALUES('diag.invalid',0)")
            db.execute("INSERT INTO agents(pc,node,sshuser,adminpub,credential,ssh_check) VALUES(1,?,'demo',?,'tok','ok')",
                       (self.pub,self.pub))
            pc=dict(id=1,host='diag.invalid')
            woke=[]
            ssh_fix.exchange(db,1,{'NodeHarbor-Check':'ok','NodeHarbor-Diag':'home_modes,sshd_off,bogus'},
                             on_complete=lambda:woke.append(1))
            self.assertEqual(db.execute('SELECT ssh_diag FROM agents WHERE pc=1').fetchone()[0],'home_modes,sshd_off')
            _,step=ssh_fix.plan(db,self.data,pc)
            self.assertIn('~',step['note'])
            self.assertIn('sshd',step['note'])
            self.assertEqual(woke,[])
            db.execute("UPDATE agents SET ssh_job=?,ssh_until=?,ssh_check='modes' WHERE pc=1",('a'*32,int(time.time())+600))
            ssh_fix.exchange(db,1,{'NodeHarbor-Check':'ok','NodeHarbor-Ack':'a'*32,'NodeHarbor-Result':'fixed'},
                             on_complete=lambda:woke.append(1))
            self.assertEqual(woke,[1])

    def test_cert_expiry_and_renew(self):
        receiver.make_certificate(self.data,'127.0.0.1')
        old_fp=receiver.fingerprint((self.data/'receiver.crt').read_text())
        exp=receiver.cert_expiry(self.data)
        self.assertGreater(exp-time.time(),360*86400)
        receiver.renew_certificate(self.data,'127.0.0.1')
        new_fp=receiver.fingerprint((self.data/'receiver.crt').read_text())
        self.assertNotEqual(old_fp,new_fp)
        self.assertTrue(list(self.data.glob('receiver.crt.bak-*')))
        self.assertTrue(list(self.data.glob('receiver.key.bak-*')))

    def test_backup_pruning(self):
        root=self.base/'backups'
        root.mkdir(parents=True)
        names=[f'2026010{i}-000000-test' for i in range(1,8)]
        for name in names:
            d=root/name
            d.mkdir()
            (d/'inventory.db').write_bytes(b'x'*100)
        supervisor.prune_backups(keep=4,protect=root/names[0])
        left=sorted(p.name for p in root.iterdir())
        self.assertEqual(left,[names[0]]+names[-4:])
        info=updates.backup_info()
        self.assertEqual(info,dict(count=5,bytes=500))

    def test_pc_events_filtered(self):
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,site) VALUES('alpha.invalid',0)")
            db.execute("INSERT INTO pc(host,site) VALUES('beta.invalid',0)")
            orbit.log(db,'alpha.invalid · В сети')
            orbit.log(db,'admin · alpha.invalid · Карточка изменена')
            orbit.log(db,'beta.invalid · Ошибка SSH')
        alpha=orbit.action({'op':'pc-events','id':1})['events']
        self.assertEqual(len(alpha),2)
        self.assertTrue(all('alpha.invalid' in e['event'] for e in alpha))

    def test_structure_compat(self):
        with orbit.database() as db:
            orbit.change_directory(db,dict(mode='create',org='Орг Тест',place='Центр'))
            sites=orbit.directory(db)
            new_site=next(s for s in sites if s['org']=='Орг Тест')
            db.execute("INSERT INTO pc(host,site,sector) VALUES('mod.invalid',?,0)",(new_site['id'],))
            pc_id=db.execute("SELECT id FROM pc WHERE host='mod.invalid'").fetchone()[0]
        with orbit.database() as db:
            rev=orbit.topology(orbit.directory(db),orbit.pcs(db),orbit.sectors(db))
            res=orbit.regroup(db,dict(mode='move',ids=[pc_id],dest=0,revision=rev,apply=True))
            self.assertEqual(res['ids'],[pc_id])
            self.assertEqual(db.execute('SELECT site FROM pc WHERE id=?',(pc_id,)).fetchone()[0],0)

    def test_multi_ip_cert_and_switch(self):
        import json
        import socket
        receiver.make_certificate(self.data,'127.0.0.1',['192.0.2.10','198.51.100.20'])
        ips=receiver.cert_ips(self.data)
        self.assertEqual(ips,['127.0.0.1','192.0.2.10','198.51.100.20'])
        receiver.renew_certificate(self.data,'127.0.0.1',['203.0.113.5'])
        self.assertEqual(receiver.cert_ips(self.data),['127.0.0.1','203.0.113.5'])
        self.assertTrue(list(self.data.glob('receiver.crt.bak-*')))
        with orbit.database() as db:
            db.execute("INSERT INTO instance VALUES(1,'server',?)",
                       (json.dumps(dict(login='adm',host='127.0.0.1',port=8443,enabled=False,backup='',salt='00'*16,hashed='',otp='',last=0,fail=0,blocked=0)),))
        with socket.socket() as s:
            s.bind(('127.0.0.2',0))
            port=s.getsockname()[1]
        with patch.object(access,'active',return_value=True), \
             patch.object(receiver,'local_ipv4s',return_value=[dict(iface='eth0',ip='127.0.0.2',state='UP')]):
            with self.assertRaises(ValueError):
                orbit.route(dict(op='listen',host='127.0.0.2',port=port),'tok')
            orbit.route(dict(op='listen',host='127.0.0.2',port=port,replaceCert=True),'tok')
            try:
                self.assertIn('127.0.0.2',receiver.cert_ips(self.data))
                with orbit.database() as db:
                    _,cfg=access.settings(db)
                    self.assertEqual(cfg['host'],'127.0.0.2')
            finally:
                receiver.stop()

    def test_edit_host_and_peer_ip(self):
        import collect
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,site,link,probed,ssh_hint) VALUES('TEST1',0,'up',1234,'')")
            db.execute("INSERT INTO agents(pc,credential) VALUES(1,?)",(access.digest('a'*43),))
        info={k:'' for k in collect.BASE+collect.EXTRA+collect.VPN}
        with orbit.database() as db:
            ok=receiver.receive(db,1,'a'*43,'',info,peer='192.0.2.55')
            self.assertTrue(ok)
        pc=orbit.pcs()[0]
        self.assertEqual(pc['host'],'TEST1')
        self.assertEqual(pc['peer_ip'],'192.0.2.55')
        with orbit.database() as db:
            rev=orbit.topology(orbit.directory(db),orbit.pcs(db),orbit.sectors(db))
        with self.assertRaises(ValueError):
            orbit.action(dict(op='edit',revision=rev,id=1,host='127.0.0.1',site=0,sector=0,label='',person='',room=''))
        with self.assertRaises(ValueError):
            orbit.remote_action(dict(op='edit',revision=rev,id=1,host='192.0.2.55',site=0,sector=0,label='',person='',room=''),
                                'k','adm',dict(sites=None,ssh=None))
        orbit.action(dict(op='edit',revision=rev,id=1,host='192.0.2.55',site=0,sector=0,label='VM2',person='',room=''))
        updated=orbit.pcs()[0]
        self.assertEqual(updated['host'],'192.0.2.55')
        self.assertEqual(updated['link'],'')
        self.assertEqual(updated['probed'],0)
        self.assertEqual(updated['ssh_hint'],'')
        self.assertTrue(updated['paired'])

    def test_auto_fill_host_and_custom_name(self):
        import collect
        info={k:'' for k in collect.BASE+collect.EXTRA+collect.VPN}
        # 1. Cyrillic label with empty host -> pending-*, then auto-fill IP preserving label.
        with orbit.database() as db:
            orbit.save(db,dict(site=0,host='',label='Вторая ВМ'))
            pc1=orbit.pcs(db)[0]
            self.assertTrue(pc1['host'].startswith('pending-'))
            self.assertEqual(pc1['label'],'Вторая ВМ')
            db.execute("INSERT INTO agents(pc,credential) VALUES(?,?)",(pc1['id'],access.digest('b'*43)))
        with orbit.database() as db:
            self.assertTrue(receiver.receive(db,pc1['id'],'b'*43,'',info,peer='192.0.2.77'))
        got1=next(x for x in orbit.pcs() if x['id']==pc1['id'])
        self.assertEqual(got1['host'],'192.0.2.77')
        self.assertEqual(got1['label'],'Вторая ВМ')
        self.assertEqual(got1['link'],'')
        self.assertEqual(got1['probed'],0)
        self.assertEqual(got1['ssh_hint'],'')
        # 2. host='TEST1', label='', link='error' -> auto-fill IP and preserve 'TEST1' as label.
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,label,site,link,probed,ssh_hint) VALUES('TEST1','',0,'error',100,'Имя ПК не найдено.')")
            pc2_id=db.execute("SELECT id FROM pc WHERE host='TEST1'").fetchone()[0]
            db.execute("INSERT INTO agents(pc,credential) VALUES(?,?)",(pc2_id,access.digest('c'*43)))
        with orbit.database() as db:
            self.assertTrue(receiver.receive(db,pc2_id,'c'*43,'',info,peer='192.0.2.55'))
        got2=next(x for x in orbit.pcs() if x['id']==pc2_id)
        self.assertEqual(got2['host'],'192.0.2.55')
        self.assertEqual(got2['label'],'TEST1')
        # 3. Loopback peer does not overwrite host.
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,label,site,link) VALUES('pending-loop','Локальный тест',0,'error')")
            pc3_id=db.execute("SELECT id FROM pc WHERE host='pending-loop'").fetchone()[0]
            db.execute("INSERT INTO agents(pc,credential) VALUES(?,?)",(pc3_id,access.digest('d'*43)))
        with orbit.database() as db:
            self.assertTrue(receiver.receive(db,pc3_id,'d'*43,'',info,peer='127.0.0.1'))
        got3=next(x for x in orbit.pcs() if x['id']==pc3_id)
        self.assertEqual(got3['host'],'pending-loop')
        # 4. Working SSH (link='up') does not overwrite host.
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,label,site,link) VALUES('work-pc','Рабочий',0,'up')")
            pc4_id=db.execute("SELECT id FROM pc WHERE host='work-pc'").fetchone()[0]
            db.execute("INSERT INTO agents(pc,credential) VALUES(?,?)",(pc4_id,access.digest('e'*43)))
        with orbit.database() as db:
            self.assertTrue(receiver.receive(db,pc4_id,'e'*43,'',info,peer='192.0.2.88'))
        got4=next(x for x in orbit.pcs() if x['id']==pc4_id)
        self.assertEqual(got4['host'],'work-pc')
        # 5. Duplicate IP collision does not raise and keeps existing host.
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,label,site,link) VALUES('dup-pc','Дубль',0,'error')")
            pc5_id=db.execute("SELECT id FROM pc WHERE host='dup-pc'").fetchone()[0]
            db.execute("INSERT INTO agents(pc,credential) VALUES(?,?)",(pc5_id,access.digest('f'*43)))
        with orbit.database() as db:
            self.assertTrue(receiver.receive(db,pc5_id,'f'*43,'',info,peer='192.0.2.77'))
        got5=next(x for x in orbit.pcs() if x['id']==pc5_id)
        self.assertEqual(got5['host'],'dup-pc')

    def test_error_journal_records_and_clears(self):
        import desk
        with orbit.database() as db:
            orbit.record_error(db,'ssh','probe','test1','Имя ПК\x07 не найдено',
                               '\x1b[31mssh: Could not resolve hostname test1\r\nName or service not known\x1b[0m\x00')
            for i in range(505):
                orbit.record_error(db,'collect','collect','h','err '+str(i),'d')
            total=db.execute('SELECT count(*) FROM errors').fetchone()[0]
        self.assertEqual(total,500)
        st=orbit.action(dict(op='state'))
        self.assertEqual(st['errorCount'],500)
        items=orbit.action(dict(op='error-log'))['errors']
        self.assertEqual(len(items),200)
        self.assertEqual(items[0]['summary'],'err 504')
        with self.assertRaises(ValueError):
            orbit.remote_action(dict(op='error-log'),'k','adm',dict(sites=None,ssh=None))
        orbit.action(dict(op='error-clear'))
        self.assertEqual(orbit.action(dict(op='error-log'))['errors'],[])
        self.assertEqual(orbit.action(dict(op='state'))['errorCount'],0)
        with orbit.database() as db:
            self.assertTrue(any('Очищен журнал ошибок' in r[0] for r in db.execute('SELECT event FROM log')))
            orbit.record_error(db,'ssh','probe','test1','Имя ПК\x07 не найдено',
                               '\x1b[31mssh: Could not resolve hostname test1\r\nName or service not known\x1b[0m\x00')
        item=orbit.action(dict(op='error-log'))['errors'][0]
        self.assertNotIn('\x1b',item['detail'])
        self.assertNotIn('\x00',item['detail'])
        self.assertNotIn('\x07',item['summary'])
        self.assertIn('Could not resolve hostname test1',item['detail'])
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,site) VALUES('fixfail.invalid',0)")
            db.execute("INSERT INTO agents(pc,node,sshuser,adminpub,credential,ssh_job,ssh_until) VALUES(1,?,'demo',?,'tok',?,0)",
                       (self.pub,self.pub,'b'*32))
            ssh_fix.exchange(db,1,{'NodeHarbor-Check':'modes'})
        fix_err=orbit.action(dict(op='error-log'))['errors'][0]
        self.assertEqual(fix_err['source'],'ssh-fix')
        self.assertEqual(fix_err['host'],'fixfail.invalid')
        captured=[]
        prev_hook=desk.on_error
        desk.on_error=lambda host,summary,detail:captured.append((host,summary,detail))
        try:
            pane=desk.Pane(['/bin/sh','-c','echo "ssh: Could not resolve hostname test1: Name or service not known" >&2; exit 255'],'test1')
            self.addCleanup(pane.close)
            res={}
            for _ in range(50):
                res=pane.tick({})
                if res['state']=='closed':
                    break
                time.sleep(.02)
        finally:
            desk.on_error=prev_hook
        self.assertEqual(len(captured),1)
        self.assertEqual(captured[0][0],'test1')
        self.assertIn('Could not resolve hostname test1',captured[0][2])
        self.assertIn('[rc=255]',captured[0][2])
