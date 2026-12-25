"""Simulate the existing user unit with no network or changes to the host."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import closing

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import legacy_install as installer
import updates as u


class Migration(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name)
        self.old=home/'Orbit'
        self.old.mkdir()
        self.base=home/'.local/opt/orbit'
        self.current=self.base/'current'
        data=home/'.local/share/orbit-linux'
        data.mkdir(parents=True)
        for obj in [patch.dict(os.environ,HOME=str(home)),patch.object(u,'DATA',data),
                    patch.object(u,'BASE',self.base),patch.object(installer.time,'sleep')]:
            obj.start()
            self.addCleanup(obj.stop)
        self.digests={}
        for name in installer.OLD:
            (self.old/name).write_bytes(b'old')
            self.digests[name]=installer.sha(b'old')
        self.meta=dict(pc=3,admin='demo',node='demo',digest=hashlib.sha256(b'test').hexdigest(),version=u.VERSION)
        cfg=json.dumps(dict(pc=3,credential='test',grant=dict(admin='demo',node='demo')))
        with closing(sqlite3.connect(data/'inventory.db')) as db:
            db.execute('CREATE TABLE instance(role,config)')
            db.execute("INSERT INTO instance VALUES('client',?)",(cfg,))
            db.commit()

    def migrate(self,fail=False):
        calls=[]
        def service(op):
            calls.append(op)
            if fail and op=='is-active':
                raise ValueError()
        with patch.object(installer,'OLD',self.digests),patch.object(installer,'service',service), \
             patch.object(installer,'active_folder',side_effect=lambda: self.current.resolve() if self.current.is_symlink() else self.old):
            result=installer.install(ROOT,self.meta)
        return result,calls

    def test_service(self):
        self.assertEqual(self.migrate(),('waiting',['stop','start','is-active']))
        self.assertEqual((self.old/'start.sh').read_bytes(),installer.WRAPPER)
        self.assertEqual((self.current/'app/VERSION').read_text().strip(),u.VERSION)
        self.assertTrue(list((self.base/'backups').glob('*/inventory.db')))

    def test_failed_service(self):
        self.assertEqual(self.migrate(True),('failed',['stop','start','is-active','stop','start']))
        self.assertEqual((self.old/'start.sh').read_bytes(),b'old')
        self.assertFalse(self.current.is_symlink())

    def test_wrong_binding(self):
        self.meta['pc']=4
        self.assertEqual(self.migrate(),('binding',[]))

    def test_nonstandard_files(self):
        (self.old/'start.sh').write_bytes(b'custom')
        self.assertEqual(self.migrate(),('path',[]))


if __name__=='__main__':
    unittest.main()
