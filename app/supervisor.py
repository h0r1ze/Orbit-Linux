"""Preserve one process lock and supervise the first start of an updated build."""
import fcntl
import os
from pathlib import Path
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing

import updates as u

child=None
stopping=False


def forward(number,frame):
    global stopping
    stopping=True
    if child is not None and child.poll() is None:
        child.send_signal(number)


def switch(folder):
    tmp=u.BASE/('.next-'+str(os.getpid()))
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(folder)
    os.replace(tmp,u.BASE/'current')


def prune_backups(keep=5,protect=None):
    parent=u.BASE/'backups'
    if not parent.is_dir():
        return
    protected=set()
    if protect:
        protected.add(Path(protect).resolve())
    trial=u.read(u.CACHE/'trial.json').get('backup')
    if trial:
        protected.add(Path(trial).resolve())
    dirs=sorted((p for p in parent.iterdir() if p.is_dir() and not p.is_symlink()),key=lambda p:p.name)
    for old in dirs[:-keep] if keep>0 else dirs:
        if old.resolve() not in protected:
            shutil.rmtree(old,ignore_errors=True)


def snapshot():
    parent=u.BASE/'backups'
    parent.mkdir(parents=True,exist_ok=True)
    backup=Path(tempfile.mkdtemp(prefix=time.strftime('%Y%m%d-%H%M%S-'),dir=parent))
    shutil.copytree(u.DATA,backup,dirs_exist_ok=True,symlinks=True,
                    ignore=shutil.ignore_patterns('*.lock','inventory.db','inventory.db-*'))
    with closing(sqlite3.connect(u.DATA/'inventory.db')) as db,closing(sqlite3.connect(backup/'inventory.db')) as clone:
        db.backup(clone)
        if clone.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise RuntimeError('Database check failed')
    prune_backups(keep=5,protect=backup)
    return backup


def restore(backup):
    # Keep the failed database for diagnosis. Never replace the process lock.
    failed=backup/'failed-start'
    failed.mkdir(exist_ok=True)
    for name in ('inventory.db-wal','inventory.db-shm','inventory.db-journal'):
        path=u.DATA/name
        if path.exists():
            os.replace(path,failed/name)
    if (u.DATA/'inventory.db').exists():
        shutil.copy2(u.DATA/'inventory.db',failed/'inventory.db')
    for file in backup.iterdir():
        if file.is_file() and not file.is_symlink():
            temp=u.DATA/('.restore-'+file.name)
            temp.unlink(missing_ok=True)
            shutil.copy2(file,temp)
            os.replace(temp,u.DATA/file.name)


def run(folder,upgrade=None):
    global child
    rd,wr=os.pipe()
    try:
        env=dict(os.environ,ORBIT_SUPERVISED='1',ORBIT_READY=str(wr))
        if upgrade:
            env['ORBIT_TRIAL']=upgrade['role']
        child=subprocess.Popen([sys.executable,'-B',str(folder/'app/orbit.py'),*sys.argv[1:]],
                               cwd=folder,env=env,pass_fds=(wr,))
    finally:
        os.close(wr)
    try:
        if upgrade:
            ready=select.select([rd],[],[],60)[0] and os.read(rd,1)==b'1'
            if not ready or child.poll() is not None:
                raise RuntimeError('New process failed startup')
            switch(folder)
            if upgrade['role']=='server':
                u.publish(upgrade['version'])
            u.write(u.CACHE/'result.json',dict(version=upgrade['version'],backup=upgrade['backup'],at=int(time.time())))
            (u.CACHE/'trial.json').unlink(missing_ok=True)
        return child.wait()
    except Exception:
        if child.poll() is None:
            child.kill()
            child.wait()
        raise
    finally:
        os.close(rd)


def main():
    args=sys.argv[1:]
    if any(arg not in ('--headless','--no-browser') for arg in args):
        os.execv(sys.executable,[sys.executable,'-B',str(u.ROOT/'orbit.py'),*args])
    os.umask(0o077)
    u.DATA.mkdir(parents=True,exist_ok=True)
    lock=(u.DATA/'process.lock').open('a')
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('NodeHarbor уже работает. Сначала остановите предыдущий процесс.')
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,forward)
    folder=u.ROOT.parent
    journal=u.CACHE/'trial.json'
    pending=u.CACHE/'pending.json'
    previous=u.read(journal)
    if previous:
        restore(Path(previous['backup']))
        folder=Path(previous['old'])
        switch(folder)
        u.write(u.CACHE/'result.json',dict(failed=previous['version'],backup=previous['backup']))
        journal.unlink()
    code=run(folder)
    while code==75 and not stopping:
        job=u.read(pending)
        pending.unlink(missing_ok=True)
        target=job.get('version','')
        backup=None
        try:
            current=(folder/'app/VERSION').read_text().strip()
            if u.version(target)<=u.version(current) or job.get('role') not in ('server','client'):
                raise ValueError('Invalid request')
            dest=Path(tempfile.mkdtemp(prefix='release-'+target+'-',dir=u.BASE))
            u.unpack(u.CACHE/target,target,dest)
            backup=snapshot()
            job.update(backup=str(backup),old=str(folder))
            u.write(journal,job)
            code=run(dest,job)
            folder=dest
        except Exception as exc:
            print('Обновление отменено · '+type(exc).__name__,file=sys.stderr,flush=True)
            if backup and journal.exists():
                restore(backup)
                switch(folder)
                journal.unlink()
            u.write(u.CACHE/'result.json',dict(failed=target,backup=str(backup or ''),at=int(time.time())))
            if stopping:
                return 1
            code=run(folder)
    return code


if __name__=='__main__':
    sys.exit(main())
