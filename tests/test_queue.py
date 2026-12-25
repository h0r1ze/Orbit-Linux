"""Offline and identity-change scenarios in an isolated inventory."""
from contextlib import ExitStack
from pathlib import Path
import tempfile
import time
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import access
import desk
import legacy
import orbit
import ssh_help
import updates


class QueueTest(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        home=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for mod in (orbit,updates):
            stack.enter_context(patch.object(mod,'DATA',home))
        orbit.init()
        pub=access.generate(home,[])
        with orbit.database() as db:
            db.execute("INSERT INTO pc(host,label,site,link,probed) VALUES('pc.invalid','Demo',0,'down',?)",(int(time.time()),))
            db.execute('INSERT INTO agents(pc,node,sshuser,adminpub,credential) VALUES(1,?,?,?,?)',
                       (pub,'demo',pub,'a'*64))
            legacy.begin(db,orbit.log)
        stack.enter_context(patch.object(legacy,'package',return_value=None))
        self.send=stack.enter_context(patch.object(legacy,'send',return_value=legacy.MESSAGES['waiting']))

    def step(self):
        legacy.cycle(orbit.database,[],orbit.log)
        with orbit.database() as db:
            return legacy.status(db)['clients'][0].get('phase')

    def test_return_after_restart(self):
        self.assertEqual(self.step(),'queued')
        self.send.assert_not_called()
        orbit.init()
        with orbit.database() as db:
            db.execute("UPDATE pc SET link='up'")
        self.assertEqual(self.step(),'waiting')
        self.assertEqual(self.step(),'waiting')
        self.send.assert_called_once()

    def test_cancel(self):
        with orbit.database() as db:
            legacy.cancel(db,orbit.log)
            db.execute("UPDATE pc SET link='up'")
        self.assertIsNone(self.step())
        self.send.assert_not_called()

    def test_rebound(self):
        with orbit.database() as db:
            db.execute("UPDATE pc SET link='up'")
            db.execute("UPDATE agents SET credential=?",('b'*64,))
        self.assertEqual(self.step(),'failed')
        self.send.assert_not_called()

    def test_reconnect_after_interruption(self):
        self.send.side_effect=['offline',legacy.MESSAGES['prepared']]
        with orbit.database() as db:
            db.execute("UPDATE pc SET link='up'")
        self.assertEqual(self.step(),'queued')
        self.assertEqual(self.step(),'queued')
        with orbit.database() as db:
            db.execute("UPDATE agents SET queue_after=0")
        self.assertEqual(self.step(),'prepared')
        self.assertEqual(self.send.call_count,2)

    def test_denial_requires_review(self):
        with orbit.database() as db:
            db.execute("UPDATE pc SET link='error',ssh_hint=?",(ssh_help.explain(b'Permission denied (publickey)'),))
        self.assertEqual(self.step(),'failed')
        with orbit.database() as db:
            db.execute("UPDATE pc SET link='up'")
        self.assertEqual(self.step(),'failed')
        self.send.assert_not_called()

    def test_terminal_failure(self):
        pane=desk.Pane(['/bin/sh','-c','echo "Permission denied (publickey)" >&2; exit 255'],'demo.invalid')
        self.addCleanup(pane.close)
        for _ in range(50):
            res=pane.tick({})
            if res['state']=='closed':
                break
            time.sleep(.02)
        self.assertIn('Вход отклонён',res['hint'])
