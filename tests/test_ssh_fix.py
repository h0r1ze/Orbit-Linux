"""SSH file-mode maintenance uses temporary homes and disposable keys only."""
from contextlib import ExitStack
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import access
import enrollment
import orbit
import ssh_fix


class FileModes(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        home=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ,HOME=str(home)))
        folder=home/'server'
        stack.enter_context(patch.object(orbit,'DATA',folder))
        orbit.init()
        pub=enrollment.public(access.generate(folder,[]))
        fp=enrollment.fingerprint(pub)
        stack.enter_context(patch.object(enrollment,'local',return_value=('demo',pub)))
        self.line='from="192.0.2.1",restrict,pty '+pub+' orbit-demo'
        self.cfg=dict(host='192.0.2.1',grant=dict(admin=fp,node=fp,user='demo',line=self.line))
        self.keys=home/'.ssh/authorized_keys'
        self.keys.parent.mkdir()
        self.keys.write_text('# example\n'+self.line+'\n')
        self.keys.chmod(0o660)
        self.pc=dict(id=1,host='demo.invalid')
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,site) VALUES('demo.invalid',0)")
            db.execute("INSERT INTO agents(pc,node,sshuser,adminpub,credential,ssh_check) VALUES(1,?,'demo',?,'example','modes')",(pub,pub))

    def test_roundtrip(self):
        before=self.keys.read_bytes()
        with orbit.database() as db:
            ssh_fix.request(db,orbit.DATA,self.pc,'client',orbit.log)
            job=ssh_fix.exchange(db,1,{'NodeHarbor-Check':ssh_fix.client(self.cfg)})
            self.assertTrue(ssh_fix.process(self.cfg,job))
            self.assertFalse(ssh_fix.process(self.cfg,job))
            self.assertEqual(self.keys.read_bytes(),before)
            self.assertEqual(self.keys.stat().st_mode&0o777,0o600)
            self.assertEqual(ssh_fix.exchange(db,1,{'NodeHarbor-Check':'ok','NodeHarbor-Ack':job,'NodeHarbor-Result':'fixed'}),'')
            self.assertEqual(db.execute('SELECT ssh_job FROM agents').fetchone()[0],'')

    def test_revocation_and_mismatch(self):
        self.cfg['grant']['user']='someone-else'
        self.assertEqual(ssh_fix.client(self.cfg,True),'changed')
        self.cfg['grant']['user']='demo'
        self.keys.write_text('# removed')
        self.assertEqual(ssh_fix.client(self.cfg,True),'removed')
        self.assertEqual(self.keys.read_text(),'# removed')
        self.keys.unlink()
        self.assertEqual(ssh_fix.client(self.cfg,True),'removed')
        self.assertFalse(self.keys.exists())

    def test_links_rejected(self):
        target=self.keys.with_name('other')
        self.keys.rename(target)
        self.keys.symlink_to(target)
        self.assertEqual(ssh_fix.client(self.cfg,True),'unsafe')
        self.keys.unlink()
        os.link(target,self.keys)
        self.assertEqual(ssh_fix.client(self.cfg,True),'unsafe')
        self.assertEqual(target.stat().st_mode&0o777,0o660)

    def test_no_write_when_not_required(self):
        self.keys.chmod(0o644)
        self.assertEqual(ssh_fix.client(self.cfg,True),'ok')
        self.assertEqual(self.keys.stat().st_mode&0o777,0o644)

    def test_expiry(self):
        with orbit.database() as db:
            ssh_fix.request(db,orbit.DATA,self.pc,'client',orbit.log)
            db.execute('UPDATE agents SET ssh_until=0')
            self.assertEqual(ssh_fix.exchange(db,1,{'NodeHarbor-Check':'modes'}),'')
            self.assertIn('истёк',db.execute('SELECT ssh_result FROM agents').fetchone()[0])

    def test_panel_key(self):
        key=orbit.DATA/'panel_ed25519'
        key.chmod(0o640)
        with orbit.database() as db:
            ssh_fix.request(db,orbit.DATA,self.pc,'panel',orbit.log)
        self.assertEqual(key.stat().st_mode&0o777,0o600)

    def test_bad_permissions_prioritized(self):
        import ssh_help
        msg=b'Load key "/tmp/panel_ed25519": bad permissions\nPermission denied (publickey).\n'
        self.assertTrue(ssh_help.explain(msg).startswith('Ошибка настроек SSH'))

    def test_regroup_sparse_site_ids(self):
        with orbit.database() as db:
            db.execute("INSERT INTO sites VALUES(10,'Демо В','Запад','SITE-10')")
            db.execute("INSERT INTO pc(host,site,sector) VALUES('sparse.invalid',10,0)")
            pc_id=db.execute("SELECT id FROM pc WHERE host='sparse.invalid'").fetchone()[0]
            rev=orbit.topology(orbit.directory(db),orbit.pcs(db),orbit.sectors(db))
        with orbit.database() as db:
            res=orbit.regroup(db,dict(mode='move',ids=[pc_id],dest=1,revision=rev,apply=True))
            self.assertEqual(res['ids'],[pc_id])
            self.assertEqual(db.execute('SELECT site FROM pc WHERE id=?',(pc_id,)).fetchone()[0],1)

    def test_ack_cleared_after_server_accept(self):
        import json
        import receiver
        with orbit.database() as db:
            cfg=dict(host='192.0.2.1',port=8443,pc=1,name='demo.invalid',
                     certificate='unused',credential='a'*43,ssh_ack='0'*32,ssh_outcome='fixed')
            db.execute("INSERT OR REPLACE INTO instance VALUES(1,'client',?)",(json.dumps(cfg),))
        def fake_post(config,report,request=None,offer=None):
            if offer is not None:
                offer['job']=''
                offer['version']=''
            return 204
        with patch.object(receiver,'post',side_effect=fake_post), \
             patch.object(receiver.collect,'inventory',return_value={}):
            self.assertTrue(receiver.send_once(orbit.database))
        with orbit.database() as db:
            _,saved=access.settings(db)
        self.assertNotIn('ssh_ack',saved)
        self.assertNotIn('ssh_outcome',saved)

    def test_multichunk_pane_diagnostic(self):
        import desk
        import time
        pane=desk.Pane(['/bin/sh','-c','echo "Warning: test" >&2; sleep 0.05; echo "Permission denied (publickey)" >&2; exit 255'],'demo.invalid')
        self.addCleanup(pane.close)
        res={}
        for _ in range(50):
            res=pane.tick({})
            if res['state']=='closed':
                break
            time.sleep(.02)
        self.assertIn('Вход отклонён',res.get('hint',''))
