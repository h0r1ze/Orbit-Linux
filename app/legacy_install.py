"""One-time, user-level transition from the official Orbit 1.0.0 client."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import closing

OLD={'orbit.py':'ea0a61c63db4c477bdff57d4f9c77b22502c63989d589fc06b40f3622271eda4',
     'start.sh':'842617c54f046b155d8c551970085727e25457a0a77316b845e833b7eddb3d79'}
UNIT='orbit-client.service'
WRAPPER=b'#!/bin/sh\nexec /bin/sh "$HOME/.local/opt/orbit/current/start.sh" "$@"\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def original(folder):
    return all((folder/name).is_file() and not (folder/name).is_symlink()
               and sha((folder/name).read_bytes())==digest for name,digest in OLD.items())


def enrolled(data,meta):
    with closing(sqlite3.connect((data/'inventory.db').as_uri()+'?mode=ro',uri=True)) as db:
        row=db.execute("SELECT config FROM instance WHERE role='client'").fetchone()
        if not row:
            return False
        cfg=json.loads(row[0])
        grant=cfg.get('grant') or {}
        return (cfg.get('pc')==meta['pc'] and grant.get('admin')==meta['admin']
                and grant.get('node')==meta['node']
                and sha(cfg['credential'].encode())==meta['digest'])


def service(*args):
    return subprocess.run(['systemctl','--user',*args,UNIT],capture_output=True,
                          text=True,timeout=25,check=True).stdout.strip()


def active_folder():
    runtime=Path('/run/user')/str(os.getuid())
    if not (runtime/'bus').exists():
        return None
    os.environ.setdefault('XDG_RUNTIME_DIR',str(runtime))
    pid=service('show','--property=MainPID','--value')
    if pid=='0':
        return None
    proc=Path('/proc')/str(int(pid))
    if proc.stat().st_uid!=os.getuid() or b'--headless' not in (proc/'cmdline').read_bytes().split(b'\0'):
        raise ValueError('Unexpected unit')
    return (proc/'cwd').resolve(strict=True)


def launcher(path,content):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(content)
        os.fchmod(f.fileno(),0o700)
    os.replace(f.name,path)


def install(root,meta):
    import supervisor
    from updates import BASE,DATA,VERSION
    current=BASE/'current'
    if VERSION!=meta['version'] or not enrolled(DATA,meta):
        return 'binding'
    with (DATA/'legacy.lock').open('a') as guard:
        fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        running=active_folder()
        direct=Path.home()/'Orbit'
        previous=current.resolve() if current.is_symlink() else None
        if current.exists() and (not previous or previous.parent!=BASE or not original(previous)):
            return 'path'
        folder=running or previous or direct
        if not folder.is_relative_to(Path.home()) or folder.is_symlink() or not original(folder):
            return 'path'
        # Keep the original program and redirect only its known launch script.
        script=folder/'start.sh' if folder!=previous else None
        old=script.read_bytes() if script else None
        backup=supervisor.snapshot()
        if script:
            (backup/'start-1.0.0.sh').write_bytes(old)
        if running:
            service('stop')
        try:
            if not enrolled(DATA,meta) or not original(folder):
                raise ValueError('Client changed')
            subprocess.run(['/bin/sh',str(root/'deploy-server.sh'),'--install-only'],
                           capture_output=True,timeout=60,check=True)
            if script:
                launcher(script,WRAPPER)
            if running:
                service('start')
                time.sleep(3)
                service('is-active')
                if active_folder()!=current.resolve():
                    raise ValueError('Service did not switch')
                return 'waiting'
            return 'prepared'
        except Exception:
            if running:
                try:
                    service('stop')
                except subprocess.SubprocessError:
                    return 'check'
            if script:
                launcher(script,old)
            if previous:
                supervisor.switch(previous)
            elif current.is_symlink():
                current.unlink()
            if running:
                service('start')
            return 'failed'


def main(stream):
    os.umask(0o077)
    if os.getuid()==0 or sys.version_info<(3,9) or not shutil.which('openssl'):
        return 'requirements'
    meta=json.loads(stream.readline(8192))
    blob=stream.read(32*1024*1024+1)
    if len(blob)>32*1024*1024 or sha(blob)!=meta['sha']:
        return 'signature'
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        bundle=tmp/'release.zip'
        bundle.write_bytes(blob)
        (tmp/'signature').write_bytes(base64.b64decode(meta['signature'],validate=True))
        (tmp/'key').write_text(meta['key'])
        # The first trust anchor comes from the already pinned admin SSH session.
        if subprocess.run(['openssl','dgst','-sha256','-verify',str(tmp/'key'),
                '-signature',str(tmp/'signature'),str(bundle)],capture_output=True,timeout=20).returncode:
            return 'signature'
        with zipfile.ZipFile(bundle) as archive:
            if archive.read('Orbit/app/VERSION').decode().strip()!=meta['version']:
                return 'signature'
            archive.extractall(tmp)
        root=tmp/'Orbit'
        sys.path.insert(0,str(root/'app'))
        return install(root,meta)


if __name__=='__main__':
    try:
        print(main(sys.stdin.buffer))
    except Exception:
        print('check')
