"""SSH reachability probing, scheduled inventory collection, and access diagnostics."""
import concurrent.futures
import fcntl
import json
import os
import re
import selectors
import sqlite3
import subprocess
import time

import collect
import ssh_help

NETWORK_ERRORS=(
    b'connection timed out',b'no route to host',b'network is unreachable',
    b'connection refused',b'connection to host timed out',
    b'temporary failure in name resolution',b'connection reset',b'connection closed by',
)


def record(db,pc,status,t,log,hint=''):
    # A late result must not overwrite newer evidence.
    old=db.execute('SELECT link,probed FROM pc WHERE id=?',(pc['id'],)).fetchone()
    if not old or old['probed']>t:
        return
    db.execute("""UPDATE pc SET link=?,probed=?,seen=max(seen,?),ssh_hint=? WHERE id=? AND host=?""",
               (status,t,t if status=='up' else 0,hint,pc['id'],pc['host']))
    if old['link']!=status:
        log(db,pc['host']+' · '+(hint or {'up':'В сети','down':'Нет связи','error':'Ошибка SSH'}[status]))


def probe(pc,ctx):
    if ctx.stopping.is_set():
        return
    if pc.get('is_local'):
        with ctx.database() as db:
            db.execute('UPDATE pc SET probed=? WHERE id=?',(ctx.now(),pc['id']))
        return
    args=ctx.ssh_for(pc['host'])+['-T','-oBatchMode=yes','-oRemoteCommand=none','-oLogLevel=ERROR',
              '-oConnectionAttempts=1',pc['host'],'true']
    raw_detail=''
    try:
        result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE,timeout=12,env=dict(os.environ,LC_ALL='C'))
        status='up' if result.returncode==0 else 'error'
        hint=ssh_help.explain(result.stderr) if result.returncode else ''
        if result.returncode:
            raw_detail=(result.stderr.decode('utf-8','replace').strip()+f' [rc={result.returncode}]').strip()
        if result.returncode==255 and any(msg in result.stderr.lower() for msg in NETWORK_ERRORS):
            status='down'
    except subprocess.TimeoutExpired:
        status='down'
        hint=ssh_help.explain(b'timed out')
        raw_detail='timeout'
    except OSError as exc:
        status='error'
        hint=ssh_help.explain(b'not installed')
        raw_detail=str(exc)
    t=ctx.now()
    with ctx.database() as db:
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT link,probed,ssh_hint FROM pc WHERE id=?',(pc['id'],)).fetchone()
        record(db,pc,status,t,ctx.log,hint)
        if status!='up' and old and old['probed']<=t and (old['link']!=status or old['ssh_hint']!=hint):
            if hasattr(ctx,'record_error'):
                ctx.record_error(db,'ssh','probe',pc['host'],hint or status,raw_detail)


def poll(ctx,force=False):
    with (ctx.DATA/'monitor.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        due=[r for r in ctx.pcs() if not r['file_only'] and (force or not 0<=ctx.now()-r['probed']<60)]
        due.sort(key=lambda r:r['probed'])
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda r:probe(r,ctx),due))


def monitor(ctx):
    while not ctx.stopping.is_set():
        try:
            poll(ctx)
        except (OSError,sqlite3.Error,RuntimeError) as err:
            print('Мониторинг:',err,flush=True)
        ctx.wake.wait(5)
        ctx.wake.clear()


def execute(host,ctx,node=''):
    if node and not re.fullmatch('[a-fA-F0-9]{8}',node):
        raise ValueError('Некорректный ID узла')
    args=ctx.ssh_for(host)+['-T','-oBatchMode=yes','-oRemoteCommand=none',host,'/usr/bin/python3 -I - '+(node or 'full')]
    with (ctx.ROOT/'collect.py').open('rb') as src, subprocess.Popen(
            args,stdin=src,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        try:
            end=time.monotonic()+32
            data=b''
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while sel.select(max(0,end-time.monotonic())):
                    chunk=os.read(p.stdout.fileno(),4096)
                    if not chunk:
                        break
                    data+=chunk
                    if len(data)>65536 or time.monotonic()>end:
                        raise ValueError()
                else:
                    raise TimeoutError()
            code=p.wait(timeout=max(0,end-time.monotonic()))
            if code:
                return None,('Ошибка SSH' if code==255 else 'Ошибка сбора')
            obj=json.loads(data)
            if type(obj)!=dict or set(obj)!=set(ctx.FIELDS) or any(
                    type(v)!=str or len(v)>512 or (v and not v.isprintable()) for v in obj.values()):
                raise ValueError()
            return json.dumps(obj),''
        finally:
            if p.poll() is None:
                p.kill()


def check(pc,ctx):
    if pc.get('file_only'):
        return True
    started=time.monotonic()
    node=pc['vpn_id'] if pc['vpn_source']=='pc' else ''
    try:
        if pc.get('is_local'):
            info,error=json.dumps(collect.inventory(True,node)),''
        else:
            info,error=execute(pc['host'],ctx,node)
    except (TimeoutError,subprocess.TimeoutExpired):
        info,error=None,'Нет ответа'
    except (ValueError,OSError,RecursionError,subprocess.CalledProcessError):
        info,error=None,'Ошибка отчёта'
    t=ctx.now()
    elapsed=round((time.monotonic()-started)*1000)
    vpn=None
    if pc['vpn_source']=='server':
        with ctx.vpn_lock:
            vpn=collect.vipnet(pc['vpn_id'])
    elif info:
        obj=json.loads(info)
        vpn={k:obj.get(k,'') for k in collect.VPN}
        if pc['vpn_id'] and vpn['node'] and vpn['node'].upper()!=pc['vpn_id']:
            vpn={'diag':'ID в ответе не совпадает'}
    with ctx.database() as db:
        db.execute("""UPDATE pc SET checked=?,error=?,info=coalesce(?,info),
            success=coalesce(?,success),elapsed=coalesce(?,elapsed),received=coalesce(?,received),
            delivery=CASE WHEN ? IS NULL THEN delivery ELSE 'ssh' END
            WHERE id=?""",(t,error,info,t if info else None,elapsed if info else None,
                            len(info.encode()) if info else None,info,pc['id']))
        if vpn is not None:
            db.execute("UPDATE pc SET vpn_info=?,vpn_at=? WHERE id=? AND vpn_id=? AND vpn_source=?",
                       (json.dumps(vpn),ctx.now(),pc['id'],pc['vpn_id'],pc['vpn_source']))
        if info and not pc.get('is_local'):
            record(db,pc,'up',t,ctx.log)
        if error and hasattr(ctx,'record_error'):
            ctx.record_error(db,'ssh' if error=='Ошибка SSH' else 'collect','collect',pc['host'],error,'')
        ctx.log(db,pc['host']+' · '+(error or 'Сведения обновлены'))
    return not error


def schedule(ctx):
    with ctx.database() as db:
        return db.execute('SELECT minutes FROM schedule WHERE id=1').fetchone()[0]


def due_sync(ctx):
    minutes=schedule(ctx)
    if minutes:
        due=[r for r in ctx.pcs() if not r['file_only'] and ctx.now()-r['checked']>=minutes*60]
        if due:
            sync(due,ctx)


def scheduled_sync(ctx):
    while not ctx.stopping.wait(12):
        try:
            due_sync(ctx)
        except (ValueError,OSError,sqlite3.Error) as err:
            print('Плановый сбор:',err,flush=True)


def sync(rows,ctx):
    with (ctx.DATA/'sync.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Сбор уже выполняется')
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            return all(list(pool.map(lambda r:check(r,ctx),rows)))


def test_access(pc,ctx):
    host=pc['host']
    args=ctx.ssh_for(host)+['-T','-oBatchMode=yes','-oRemoteCommand=none','-oConnectionAttempts=1',host,'true']
    with ctx.database() as db:
        ctx.log(db,host+' · Диагностика SSH')
    try:
        result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE,timeout=12,env=dict(os.environ,LC_ALL='C'))
    except subprocess.TimeoutExpired:
        detail='Истекло время ожидания. Проверьте маршрут и доступ через ViPNet.'
        with ctx.database() as db:
            db.execute('BEGIN IMMEDIATE')
            if not pc.get('is_local'):
                record(db,pc,'down',ctx.now(),ctx.log,detail)
            if hasattr(ctx,'record_error'):
                ctx.record_error(db,'ssh','test-access',host,detail,'timeout')
        return dict(ok=False,detail=detail)
    except OSError as exc:
        detail='Не удалось запустить клиент /usr/bin/ssh. Проверьте установку OpenSSH.'
        with ctx.database() as db:
            db.execute('BEGIN IMMEDIATE')
            if not pc.get('is_local'):
                record(db,pc,'error',ctx.now(),ctx.log,detail)
            if hasattr(ctx,'record_error'):
                ctx.record_error(db,'ssh','test-access',host,detail,str(exc))
        return dict(ok=False,detail=detail)
    if result.returncode:
        hint=ssh_help.explain(result.stderr)
        status='error'
        if result.returncode==255 and any(msg in result.stderr.lower() for msg in NETWORK_ERRORS):
            status='down'
        raw_detail=(result.stderr.decode('utf-8','replace').strip()+f' [rc={result.returncode}]').strip()
        with ctx.database() as db:
            db.execute('BEGIN IMMEDIATE')
            if not pc.get('is_local'):
                record(db,pc,status,ctx.now(),ctx.log,hint)
            if hasattr(ctx,'record_error'):
                ctx.record_error(db,'ssh','test-access',host,hint,raw_detail)
        return dict(ok=False,detail=hint)
    if not pc.get('is_local'):
        with ctx.database() as db:
            db.execute('BEGIN IMMEDIATE')
            record(db,pc,'up',ctx.now(),ctx.log)
    try:
        info,error=execute(host,ctx)
    except (OSError,ValueError,subprocess.TimeoutExpired,RecursionError) as exc:
        info,error=None,str(exc)
    if not info:
        if hasattr(ctx,'record_error'):
            with ctx.database() as db:
                ctx.record_error(db,'collect','test-access',host,'SSH-вход прошёл, сбор не удался.',error)
        return dict(ok=False,detail='SSH-вход прошёл. Сбор не удался. Проверьте /usr/bin/python3, доступ к /proc и вывод при входе.')
    return dict(ok=True,detail='Вход по SSH и пробный сбор прошли. Имя в отчёте: '+json.loads(info)['hostname'])
