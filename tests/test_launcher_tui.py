"""Tests for the interactive terminal menu launcher."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import launcher_tui as tui
import orbit


class LauncherTuiTest(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.home=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ,HOME=str(self.home)))
        self.data=self.home/'.local/share/orbit-linux'

    def test_status_new_profile(self):
        st=tui.collect_status(ROOT,self.data)
        self.assertEqual(st['role'],'new')
        self.assertFalse(st['running'])
        self.assertEqual(st['version'],(ROOT/'app/VERSION').read_text().strip())

    def test_status_server_and_client_profile(self):
        with patch.object(orbit,'DATA',self.data):
            orbit.init()
            with orbit.database() as db:
                db.execute("INSERT INTO instance VALUES(1,'server',?)",(json.dumps({'enabled':True}),))
                db.execute("INSERT INTO pc(host,site) VALUES('demo.invalid',0)")
        st=tui.collect_status(ROOT,self.data)
        self.assertEqual(st['role'],'server')
        self.assertIn('ПК: 1',st['db_summary'])
        self.assertIn('HTTPS вкл',st['db_summary'])
        with patch.object(orbit,'DATA',self.data):
            with orbit.database() as db:
                db.execute("UPDATE instance SET role='client',config=? WHERE id=1",
                           (json.dumps({'host':'192.0.2.10','port':8443,'grant':{'user':'demo'}}),))
        st=tui.collect_status(ROOT,self.data)
        self.assertEqual(st['role'],'client')
        self.assertIn('192.0.2.10:8443',st['db_summary'])
        self.assertIn('SSH вкл',st['db_summary'])

    def test_render_box_alignment(self):
        st=tui.collect_status(ROOT,self.data)
        for width in (68,80,100):
            out=tui.render_menu(st,tui.MAIN_ITEMS,1,width=width,color=True)
            self.assertIn('▸ 2',tui.strip_ansi(out))
            box_lines=[s for l in out.splitlines() if (s:=tui.strip_ansi(l)).startswith(('╭','│','├','╰'))]
            self.assertEqual(len(box_lines),6)
            self.assertEqual(len({len(l) for l in box_lines}),1)

    def test_start_sh_non_tty_and_doctor(self):
        res=subprocess.run(['sh','start.sh','--doctor'],cwd=ROOT,
                           env=dict(os.environ,HOME=str(self.home)),
                           stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=15)
        self.assertIn(res.returncode,(0,1))
        self.assertNotIn('[↑/↓]',res.stdout)

    def test_tui_pty_navigation(self):
        master,slave=pty.openpty()
        proc=subprocess.Popen([sys.executable,'-B',str(ROOT/'app/launcher_tui.py')],
                              cwd=ROOT,stdin=slave,stdout=slave,stderr=slave,
                              env=dict(os.environ,HOME=str(self.home),TERM='xterm-256color'),
                              start_new_session=True)
        os.close(slave)
        buf=b''
        try:
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and b'NODEHARBOR' not in buf:
                if select.select([master],[],[],0.1)[0]:
                    buf+=os.read(master,4096)
            self.assertIn(b'NODEHARBOR',buf)
            os.write(master,b'\x1b[B')
            time.sleep(0.15)
            os.write(master,b'q')
            rc=proc.wait(timeout=5)
            self.assertEqual(rc,0)
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_find_and_stop_old_processes(self):
        proc=subprocess.Popen(['sh','start.sh','--no-browser'],cwd=ROOT,
                              env=dict(os.environ,HOME=str(self.home)),
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        try:
            url=proc.stdout.readline().strip()
            self.assertTrue(url.startswith('http://127.0.0.1:'),url)
            self.assertTrue(tui.lock_busy(self.data))
            procs=tui.find_processes(self.home)
            self.assertTrue(procs)
            stopped,remaining,units=tui.stop_processes(self.home,self.data,include_systemd=False)
            self.assertTrue(stopped)
            self.assertEqual(remaining,[])
            self.assertEqual(units,[])
            proc.wait(timeout=5)
            self.assertFalse(tui.lock_busy(self.data))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()

    def test_start_sh_stop_flag(self):
        proc=subprocess.Popen(['sh','start.sh','--no-browser'],cwd=ROOT,
                              env=dict(os.environ,HOME=str(self.home)),
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        try:
            url=proc.stdout.readline().strip()
            self.assertTrue(url.startswith('http://127.0.0.1:'),url)
            res=subprocess.run(['sh','start.sh','--stop'],cwd=ROOT,
                               env=dict(os.environ,HOME=str(self.home)),
                               capture_output=True,text=True,timeout=15)
            self.assertEqual(res.returncode,0,res.stdout+res.stderr)
            self.assertIn('Остановлены процессы',res.stdout)
            proc.wait(timeout=5)
            self.assertFalse(tui.lock_busy(self.data))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
