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
