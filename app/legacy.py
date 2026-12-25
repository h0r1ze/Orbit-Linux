"""Owner-only distribution of this exact signed build to enrolled legacy clients."""
import base64
import hashlib
import json
import re
import shlex
import subprocess
import tempfile
import os
import time
import sqlite3
import ssh_help
from concurrent.futures import ThreadPoolExecutor,as_completed
from pathlib import Path

import access
import enrollment
import updates as u

def initialize(db):
    columns={r['name'] for r in db.execute('PRAGMA table_info(agents)')}
    for name in ('queue_version','queue_id','queue_phase','queue_note'):
        if name not in columns:
            db.execute(f"ALTER TABLE agents ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
    if 'queue_after' not in columns:
        db.execute('ALTER TABLE agents ADD COLUMN queue_after INTEGER NOT NULL DEFAULT 0')


def identity(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()


def queued(db):
    return {r['pc']:r for r in db.execute("""SELECT a.pc,a.queue_id,a.queue_version,a.queue_phase,
        a.queue_after,a.queue_note,p.link,p.probed,p.ssh_hint FROM agents a JOIN pc p ON p.id=a.pc
        WHERE a.queue_phase!='' AND COALESCE(a.app_version,'')=''""")}


MESSAGES={'waiting':'Служба запущена · ждём отчёта','prepared':'Установлено · нужен перезапуск клиента',
          'binding':'Привязка не совпала','path':'Проверьте путь и версию 1.0.0',
          'signature':'Ошибка проверки пакета','requirements':'Проверьте Python и OpenSSL',
          'ssh':'Нет связи или доступа SSH','check':'Проверьте состояние клиента',
          'failed':'Переход отменён · возвращён старый запуск'}


def candidates(db,pc=None):
    rows=db.execute("""SELECT a.pc,a.node,a.sshuser,a.adminpub,a.credential,p.host
        FROM agents a JOIN pc p ON p.id=a.pc WHERE p.is_local=0 AND p.file_only=0
        AND a.credential IS NOT NULL AND COALESCE(a.app_version,'')=''
        AND a.node IS NOT NULL AND a.sshuser IS NOT NULL AND a.adminpub IS NOT NULL"""+(' AND a.pc=?' if pc else ''), (pc,) if pc else ())
    eligible={}
    if not (u.DATA/'panel_ed25519').is_file():
        return eligible
    pub=access.keyinfo(u.DATA)
    for r in rows:
        try:
            if (not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',r['host'])
                    or re.match(r'^(localhost([.]|$)|127[.]|0[.])',r['host'],re.I)
                    or not re.fullmatch('[a-f0-9]{64}',r['credential'])
                    or enrollment.public(r['adminpub'])!=enrollment.public(pub)):
                continue
            enrollment.public(r['node'])
            enrollment.username(r['sshuser'])
            eligible[r['pc']]=dict(r)
        except ValueError:
            continue
    return eligible


def status(db):
    state=u.status(db)
    eligible=candidates(db)
    jobs=queued(db)
    for c in state['clients']:
        pc=c.pop('pc')
        r=eligible.get(pc)
        c['legacySSH']=bool(r)
        job=jobs.get(pc)
        if not job or not r:
            continue
        if job['queue_version']!=u.VERSION or job['queue_id']!=identity(r):
            c.update(phase='failed',migration='Данные изменились. Подтвердите обновление заново.')
            continue
        phase=job['queue_phase']
        note=job['queue_note']
        if phase=='queued' and job['link']=='down':
            note='Нет связи. Продолжим автоматически.'
        c.update(phase=phase,migration=note)
    return state


def package():
    prefix='https://github.com/'+u.REPO+'/releases/download/v'+u.VERSION+'/'
    u.fetch(u.VERSION,lambda name,limit:u.github(prefix+name,limit))
    folder=u.CACHE/u.VERSION
    with tempfile.TemporaryDirectory(dir=u.CACHE) as tmp:
        u.unpack(folder,u.VERSION,Path(tmp))
        command='/usr/bin/python3 -I -B -c '+shlex.quote((Path(tmp)/'app/legacy_install.py').read_text())
    blob=(folder/u.ZIP).read_bytes()
    meta=dict(version=u.VERSION,sha=hashlib.sha256(blob).hexdigest(),
              signature=base64.b64encode((folder/u.SIG).read_bytes()).decode(),
              key=(u.ROOT/'release.pub').read_text())
    return command,meta,blob


def send(database,ssh,r,bundle):
    with database() as db:
        if u.blocked() or candidates(db,r['pc']).get(r['pc'])!=r:
            return 'deferred'
    command,meta,blob=bundle
    header=dict(meta,pc=r['pc'],digest=r['credential'],admin=enrollment.fingerprint(r['adminpub']),
                node=enrollment.fingerprint(r['node']))
    args=ssh+enrollment.options(u.DATA,r)+['-T','-oBatchMode=yes','-oRemoteCommand=none',
        '-oPreferredAuthentications=publickey','-oIdentityAgent=none','--',r['host'],command]
    try:
        job=subprocess.run(args,input=json.dumps(header).encode()+b'\n'+blob,
                           capture_output=True,timeout=210,env=dict(os.environ,LC_ALL='C'))
        if job.returncode==255:
            hint=ssh_help.explain(job.stderr)
            if any(x in job.stderr.lower() for x in (b'timed out',b'no route',b'unreachable',b'connection refused',b'connection reset',b'connection closed by')):
                return 'offline'
            return hint
        return MESSAGES.get(job.stdout.decode(errors='replace').strip(),MESSAGES['check'])
    except subprocess.TimeoutExpired:
        return 'Истекло время · проверьте отчёт'


def begin(db,log):
    with u.guard:
        if u.state['busy']:
            raise ValueError('Дождитесь окончания текущей операции.')
        jobs=queued(db)
        count=0
        for pc,r in candidates(db).items():
            old=jobs.get(pc)
            if (old and old['queue_version']==u.VERSION and old['queue_id']==identity(r)
                    and old['queue_phase']!='failed'):
                continue
            db.execute("""UPDATE agents SET queue_version=?,queue_id=?,queue_phase='queued',
                queue_note='В очереди',queue_after=0 WHERE pc=? AND credential=?""",
                (u.VERSION,identity(r),pc,r['credential']))
            count+=1
        if not count:
            raise ValueError('Нет новых компьютеров для очереди.')
        log(db,'Обновление по SSH до v'+u.VERSION+' · добавлено в очередь '+str(count))


def cancel(db,log):
    with u.guard:
        n=db.execute("""UPDATE agents SET queue_phase='',queue_note='',queue_id=''
                     WHERE queue_phase='queued'""").rowcount
        log(db,'Отменено ожидающих обновлений по SSH · '+str(n))


def mark(db,r,phase,note,after=0):
    return db.execute("""UPDATE agents SET queue_phase=?,queue_note=?,queue_after=?
        WHERE pc=? AND queue_id=? AND queue_version=? AND queue_phase!=''
        AND COALESCE(app_version,'')=''""",
        (phase,note,after,r['pc'],identity(r),u.VERSION)).rowcount


def next_batch(db,log):
    jobs=queued(db)
    if not jobs:
        return []
    eligible=candidates(db)
    batch=[]
    now=int(time.time())
    for pc,j in jobs.items():
        r=eligible.get(pc)
        if not r or j['queue_version']!=u.VERSION or identity(r)!=j['queue_id']:
            if j['queue_phase']!='failed':
                db.execute("UPDATE agents SET queue_phase='failed' WHERE pc=?",(pc,))
            continue
        if j['queue_phase']=='sending':
            mark(db,r,'failed','Сервер перезапущен во время передачи. Проверьте версию перед повтором.')
            continue
        if j['queue_phase']!='queued' or now<j['queue_after']:
            continue
        if j['link']=='error' and j['probed']>=now-90 and j['probed']>=j['queue_after']:
            note=j['ssh_hint'] or ssh_help.GENERIC
            if mark(db,r,'failed',note):
                log(db,r['host']+' · '+note)
            continue
        if j['link']!='up' or j['probed']<max(j['queue_after'],now-90):
            continue
        if mark(db,r,'sending','Передаём пакет и проверяем установку'):
            batch.append(r)
        if len(batch)==4:
            break
    return batch


def finish(db,r,message,log):
    after=0
    if message in ('offline','deferred'):
        phase='queued'
        after=int(time.time())+15
        message='Ждём связи по SSH' if message=='offline' else 'Ждём завершения других операций'
    elif message==MESSAGES['waiting']:
        phase='waiting'
    elif message==MESSAGES['prepared']:
        phase='prepared'
    else:
        phase='failed'
    if mark(db,r,phase,message,after):
        log(db,r['host']+' · Обновление по SSH · '+message)


def cycle(database,ssh,log):
    with u.guard:
        if u.state['busy'] or u.blocked():
            return
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            targets=next_batch(db,log)
        if not targets:
            return
        u.state.update(busy=True,message='Готовим пакет для передачи по SSH')
    try:
        try:
            bundle=package()
        except Exception:
            with database() as db:
                for r in targets:
                    finish(db,r,'Не удалось проверить пакет. Проверьте доступ сервера к релизу и повторите.',log)
            return
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs={pool.submit(send,database,ssh,r,bundle):r for r in targets}
            for job in as_completed(jobs):
                try:
                    message=job.result()
                except Exception:
                    message=MESSAGES['check']
                with database() as db:
                    finish(db,jobs[job],message,log)
    finally:
        with u.guard:
            u.state.update(busy=False,message='')


def worker(database,ssh,log,stop):
    while not stop.wait(5):
        try:
            cycle(database,ssh,log)
        except (sqlite3.Error,OSError,ValueError) as err:
            print('Очередь обновлений:',err,flush=True)
