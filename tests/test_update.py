"""Integration tests with temporary keys, two local profiles and a simulated GitHub release."""
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import access
import updates


def wait(predicate,timeout=45):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        if predicate():
            return
        time.sleep(.2)
    raise AssertionError('Condition not reached')


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        self.old=self.base/'old'
        self.new=self.base/'new'
        self.release=self.base/'release'
        key=self.base/'test.pem'
        subprocess.run(['openssl','genrsa','-out',key,'2048'],check=True,capture_output=True)
        for folder,v in ((self.old,'1.1.0'),(self.new,'1.1.1')):
            shutil.copytree(ROOT,folder,ignore=shutil.ignore_patterns('.git','__pycache__','.dist'))
            subprocess.run(['openssl','pkey','-in',key,'-pubout','-out',folder/'app/release.pub'],check=True)
            (folder/'app/VERSION').write_text(v)
            with (folder/'app/updates.py').open('a') as f:
                f.write("""
def github(url,limit):
    if url==API:
        return json.dumps(dict(tag_name='v1.1.1',draft=False,prerelease=False,assets=[dict(name=ZIP),dict(name=SIG)])).encode()
    return (Path(__file__).resolve().parents[2]/'release'/url.split('/')[-1]).read_bytes()
""")
        subprocess.run([sys.executable,'tools/build.py'],cwd=self.old,check=True)
        self.build()

    def build(self):
        subprocess.run([sys.executable,'tools/build.py','--key',self.base/'test.pem','--out',self.release],cwd=self.new,check=True)

    def start(self,name,headless=False):
        home=self.base/name
        home.mkdir(exist_ok=True)
        proc=subprocess.Popen(['sh','start.sh','--headless' if headless else '--no-browser'],
            cwd=self.old,env=dict(os.environ,HOME=str(home)),stdout=subprocess.PIPE,text=True)
        def stop():
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(12)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(5)
            proc.stdout.close()
        self.addCleanup(stop)
        self.last_process=proc
        if headless:
            return
        url=proc.stdout.readline().strip()
        address,token=url.removeprefix('http://').split('/#')
        session=''
        def call(op,**args):
            nonlocal session
            conn=http.client.HTTPConnection(address,timeout=15)
            try:
                conn.request('POST','/api',json.dumps(dict(op=op,**args)),
                    {'Origin':'http://'+address,'Content-Type':'application/json',
                     'Authorization':'Bearer '+token,'X-Orbit-Session':session})
                answer=json.load(conn.getresponse())
                if 'session' in answer:
                    session=answer['session']
                self.assertNotIn('error',answer)
                return answer
            finally:
                conn.close()
        return call

    def server(self):
        call=self.start('srv')
        secret=call('enroll',login='operator')['secret']
        if time.time()%30>28:
            time.sleep(2)
        call('create-server',password=secrets.token_urlsafe(24),code=access.pyotp.TOTP(secret).now())
        wait(lambda:not call('update-status')['busy'])
        self.assertEqual(call('update-status')['latest'],'1.1.1')
        return call

    def result(self,name):
        return updates.read(self.base/name/'.local/opt/orbit/updates/result.json')

    def test_signed_rollout(self):
        call=self.server()
        with socket.socket() as test:
            test.bind(('127.0.0.1',0))
            port=test.getsockname()[1]
        call('listen',host='127.0.0.1',port=port)
        call('add',host='test.invalid',site=0,sector=0,label='Fixture',room='302',person='Fixture')
        card=call('invite',id=1)
        client=self.start('pc')
        fp=client('read-invite',card=card)['fingerprint']
        client('pair-client',card=card,fingerprint=fp)
        wait(lambda:(call('update-status')['clients'] or [{}])[0].get('app_version')=='1.1.0')
        call('update-all',version='1.1.1')
        wait(lambda:self.result('srv'))
        self.assertEqual(self.result('srv')['version'],'1.1.1')
        client('send-now')
        wait(lambda:self.result('pc'))
        for name in ('pc','srv'):
            result=self.result(name)
            self.assertEqual(result['version'],'1.1.1')
            self.assertTrue((Path(result['backup'])/'inventory.db').exists())
            self.assertEqual((self.base/name/'.local/opt/orbit/current/app/VERSION').read_text(),'1.1.1')
            db=sqlite3.connect(self.base/name/'.local/share/orbit-linux/inventory.db')
            backup=sqlite3.connect(Path(result['backup'])/'inventory.db')
            try:
                get=lambda conn:json.loads(conn.execute('SELECT config FROM instance').fetchone()[0])
                for field in (['credential','certificate'] if name=='pc' else ['otp','hashed','login']):
                    self.assertEqual(get(db)[field],get(backup)[field])
                if name=='srv':
                    self.assertEqual(db.execute('SELECT room FROM pc').fetchone()[0],'302')
                    wait(lambda:db.execute('SELECT app_version FROM agents').fetchone()[0]=='1.1.1')
            finally:
                db.close()
                backup.close()

    def test_tampering(self):
        call=self.server()
        with (self.release/updates.ZIP).open('ab') as f:
            f.write(b'corrupt')
        call('update-all',version='1.1.1')
        wait(lambda:not call('update-status')['busy'])
        self.assertIn('Подпись',call('update-status')['issue'])
        self.assertFalse(self.result('srv'))

    def test_rollback(self):
        (self.new/'app/orbit.py').write_text('raise SystemExit(1)')
        self.build()
        call=self.server()
        call('update-all',version='1.1.1')
        wait(lambda:self.result('srv'))
        self.assertEqual(self.result('srv')['failed'],'1.1.1')
        self.assertEqual((self.base/'srv/.local/opt/orbit/current').resolve(),self.old)
        self.assertFalse((self.base/'srv/.local/opt/orbit/updates/rollout.json').exists())
        # Wait for the restored owner console rather than terminating during import.
        self.last_process.stdout.readline()
        address=self.last_process.stdout.readline().strip()
        self.assertTrue(address.startswith('http://127.0.0.1:'))
        self.assertIsNone(self.last_process.poll())


if __name__=='__main__':
    unittest.main()
