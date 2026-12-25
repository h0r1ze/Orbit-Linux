"""Owner-only distribution of this exact signed build to enrolled legacy clients."""
import base64
import hashlib
import json
import re
import shlex
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor,as_completed
from pathlib import Path

import access
import enrollment
import updates as u

results={}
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
    for c in state['clients']:
        r=eligible.get(c.pop('pc'))
        c['legacySSH']=bool(r)
        if r:
            c['migration']=results.get((r['pc'],r['credential']),'')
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
            return 'Пропущено · обновите сведения'
    command,meta,blob=bundle
    header=dict(meta,pc=r['pc'],digest=r['credential'],admin=enrollment.fingerprint(r['adminpub']),
                node=enrollment.fingerprint(r['node']))
    args=ssh+enrollment.options(u.DATA,r)+['-T','-oBatchMode=yes','-oRemoteCommand=none',
        '-oPreferredAuthentications=publickey','-oIdentityAgent=none','--',r['host'],command]
    try:
        job=subprocess.run(args,input=json.dumps(header).encode()+b'\n'+blob,
                           capture_output=True,timeout=210)
        if job.returncode==255:
            return MESSAGES['ssh']
        return MESSAGES.get(job.stdout.decode(errors='replace').strip(),MESSAGES['check'])
    except subprocess.TimeoutExpired:
        return 'Истекло время · проверьте отчёт'


def run(database,ssh,targets,log):
    try:
        bundle=package()
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs={pool.submit(send,database,ssh,r,bundle):r for r in targets}
            for i,job in enumerate(as_completed(jobs),1):
                r=jobs[job]
                try:
                    message=job.result()
                except Exception:
                    message=MESSAGES['check']
                results[r['pc'],r['credential']]=message
                u.state['message']=f'Обработано по SSH · {i} из {len(jobs)}'
                with database() as db:
                    log(db,r['host']+' · Переход по SSH · '+message)
    except Exception:
        u.state['issue']='Переход прерван. Проверьте доступ к подписанному релизу v'+u.VERSION+' и журнал.'
    finally:
        with u.guard:
            u.state['busy']=False


def begin(db,database,ssh,log):
    with u.guard:
        if u.state['busy'] or u.blocked():
            raise ValueError('Дождитесь завершения текущих операций.')
        targets=list(candidates(db).values())
        if not targets:
            raise ValueError('Нет клиентов для перехода по SSH.')
        results.clear()
        log(db,'Владелец запустил переход на v'+u.VERSION+' по SSH · ПК '+str(len(targets)))
        u.state.update(busy=True,issue='',message='Проверяем подписанный пакет v'+u.VERSION)
        threading.Thread(target=run,args=(database,list(ssh),targets,log),daemon=True).start()
