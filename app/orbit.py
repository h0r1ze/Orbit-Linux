#!/usr/bin/env python3
"""Multi-user Linux inventory console."""
import structure, monitor as _monitor, ssh_fix, ssh_help, legacy, updates, transfer, collect, socket, access, receiver, enrollment, viewers, recovery
import csv, threading, sys, desk, doctor, repair
import argparse, concurrent.futures, datetime, fcntl, http.server, json, os, pathlib, re
import secrets, selectors, shlex, shutil, sqlite3, subprocess, time, webbrowser
from contextlib import contextmanager, closing

ROOT = pathlib.Path(__file__).resolve().parent
DATA = pathlib.Path.home()/'.local/share/orbit-linux'
TOKEN = secrets.token_hex(32)
FIELDS = collect.BASE+collect.EXTRA+collect.VPN
SSH = ['/usr/bin/ssh','-a','-x','-oStrictHostKeyChecking=yes','-oClearAllForwardings=yes',
       '-oControlPath=none','-oPermitLocalCommand=no','-oUpdateHostKeys=no','-oConnectTimeout=8']

def ssh_for(host):
    with database() as db:
        if db.execute('SELECT 1 FROM pc WHERE host=? AND file_only=1',(host,)).fetchone():
            raise ValueError('Сначала разрешите сетевое подключение в карточке ПК.')
        row=db.execute('SELECT a.* FROM agents a JOIN pc p ON p.id=a.pc WHERE p.host=? AND a.node IS NOT NULL',(host,)).fetchone()
    return SSH+enrollment.options(DATA,row) if row else SSH

def now():
    return int(time.time())

@contextmanager
def database():
    with closing(sqlite3.connect(DATA/'inventory.db', timeout=10)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db

def init():
    os.umask(0o077)
    DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
    DATA.chmod(0o700)
    with database() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS pc(id INTEGER PRIMARY KEY AUTOINCREMENT,
          site INTEGER NOT NULL, host TEXT UNIQUE COLLATE NOCASE, label TEXT,
          checked INTEGER DEFAULT 0, success INTEGER DEFAULT 0,
          error TEXT DEFAULT '', info TEXT DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, at INTEGER, event TEXT);
        CREATE TABLE IF NOT EXISTS errors(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          at INTEGER NOT NULL,
          kind TEXT NOT NULL,
          source TEXT NOT NULL,
          host TEXT NOT NULL DEFAULT '',
          summary TEXT NOT NULL,
          detail TEXT NOT NULL DEFAULT ''
        );
        """)

        access.initialize(db)
        viewers.init(db)
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, org TEXT NOT NULL, place TEXT NOT NULL, code TEXT UNIQUE)')
        if not db.execute('SELECT 1 FROM sites LIMIT 1').fetchone():
            db.executemany('INSERT INTO sites VALUES(?,?,?,?)',[
                (0,'Демо А','Север','DEMO-A-N'),(1,'Демо А','Юг','DEMO-A-S'),(2,'Демо Б','Центр','DEMO-B')])
        columns={r['name'] for r in db.execute('PRAGMA table_info(pc)')}
        db.execute('CREATE TABLE IF NOT EXISTS sectors(id INTEGER PRIMARY KEY AUTOINCREMENT, anchor INTEGER NOT NULL, name TEXT NOT NULL)')
        if 'ssh_hint' not in columns:
            db.execute("ALTER TABLE pc ADD COLUMN ssh_hint TEXT NOT NULL DEFAULT ''")
        legacy.initialize(db)
        ssh_fix.initialize(db)
        if 'room' not in columns:
            db.execute("ALTER TABLE pc ADD COLUMN room TEXT NOT NULL DEFAULT ''")
        if 'pinned' not in columns:
            db.execute('ALTER TABLE pc ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0')
        if 'sector' not in columns:
            db.execute("ALTER TABLE pc ADD COLUMN sector INTEGER NOT NULL DEFAULT 0")
        if 'file_only' not in columns:
            db.execute('ALTER TABLE pc ADD COLUMN file_only INTEGER NOT NULL DEFAULT 0')
        if 'person' not in columns:
            db.execute("ALTER TABLE pc ADD COLUMN person TEXT NOT NULL DEFAULT ''")
        for name,default in [('vpn_id',"''"),('vpn_expected',"''"),('vpn_source',"'pc'"),
                             ('vpn_info',"'{}'"),('vpn_at','0'),('elapsed','0'),('received','0')]:
            if name not in columns:
                kind='INTEGER' if default=='0' else 'TEXT'
                db.execute(f'ALTER TABLE pc ADD COLUMN {name} {kind} NOT NULL DEFAULT {default}')
        db.execute('CREATE TABLE IF NOT EXISTS schedule(id INTEGER PRIMARY KEY,minutes INTEGER NOT NULL)')
        db.execute('INSERT OR IGNORE INTO schedule VALUES(1,0)')
        if 'is_local' not in [r['name'] for r in db.execute('PRAGMA table_info(pc)')]:
            db.execute('ALTER TABLE pc ADD COLUMN is_local INTEGER NOT NULL DEFAULT 0')
        db.execute('CREATE UNIQUE INDEX IF NOT EXISTS one_local ON pc(is_local) WHERE is_local=1')
        if 'seen' not in [r['name'] for r in db.execute('PRAGMA table_info(pc)')]:
            db.execute('ALTER TABLE pc ADD COLUMN seen INTEGER DEFAULT 0')
            db.execute('ALTER TABLE pc ADD COLUMN probed INTEGER DEFAULT 0')
            db.execute("ALTER TABLE pc ADD COLUMN link TEXT DEFAULT ''")
            db.execute('UPDATE pc SET seen=success')

wake=threading.Event()
stopping=threading.Event()

def _self():
    return sys.modules[__name__]

def record(db,pc,status,t,hint=''):
    return _monitor.record(db,pc,status,t,log,hint)

def probe(pc):
    return _monitor.probe(pc,_self())

def poll(force=False):
    return _monitor.poll(_self(),force)

def monitor():
    return _monitor.monitor(_self())

operator=threading.local()

def log(db,event):
    if getattr(operator,'login',None):
        event=operator.login+' · '+event
    db.execute('INSERT INTO log(at,event) VALUES(?,?)',(now(),event))

def _clean_text(val,limit):
    s=str(val or '').replace('\r\n','\n').replace('\r','\n')
    s=re.sub(r'\x1b\[[0-9;?]*[ -/]*[@-~]','',s)
    s=re.sub(r'[\x00-\x09\x0b-\x1f\x7f]','',s).strip()
    return s[:limit]

def record_error(db,kind,source,host,summary,detail=''):
    kind=_clean_text(kind,32) or 'system'
    source=_clean_text(source,48) or 'api'
    host=_clean_text(host,253)
    summary=_clean_text(summary,300) or 'Неизвестная ошибка'
    detail=_clean_text(detail,1500)
    db.execute('INSERT INTO errors(at,kind,source,host,summary,detail) VALUES(?,?,?,?,?,?)',
               (now(),kind,source,host,summary,detail))
    db.execute('DELETE FROM errors WHERE id <= (SELECT coalesce(max(id),0)-500 FROM errors)')

def pcs(db=None):
    if db is None:
        with database() as conn:
            return pcs(conn)
    result=[dict(r) for r in db.execute("SELECT pc.*,coalesce(agents.reported,0) AS reported,coalesce(agents.peer_ip,'') AS peer_ip,agents.credential IS NOT NULL AS paired,agents.sshuser,agents.node,agents.ssh_result,agents.ssh_diag,agents.ssh_until,coalesce(length(agents.ssh_job),0)>0 AS ssh_pending,agents.until AS invited FROM pc LEFT JOIN agents ON pc.id=agents.pc ORDER BY pc.id")]
    for pc in result:
        node=pc.pop('node')
        if node:
            pc['nodeFP']=enrollment.fingerprint(node)
    return result

def execute(host,node=''):
    return _monitor.execute(host,_self(),node)

vpn_lock=threading.Lock()

def check(pc):
    return _monitor.check(pc,_self())

def schedule():
    return _monitor.schedule(_self())

def due_sync():
    return _monitor.due_sync(_self())

def scheduled_sync():
    return _monitor.scheduled_sync(_self())

def sync(rows):
    return _monitor.sync(rows,_self())

def launch(args):
    for name,flag in [('x-terminal-emulator','-e'),('gnome-terminal','--'),('konsole','-e'),
                      ('xfce4-terminal','-x'),('mate-terminal','-x'),('xterm','-e')]:
        path=shutil.which(name,path='/usr/bin:/bin')
        if path:
            options=['--maximize'] if name in ('mate-terminal','gnome-terminal','xfce4-terminal') else []
            subprocess.Popen([path]+options+[flag]+args,start_new_session=True)
            return
    raise ValueError('Нет поддерживаемого терминала. Выполните в терминале '+shlex.join(args))

def terminal(host):
    launch(ssh_for(host)+[host])

def targets(ids):
    if (type(ids)!=list or not ids or any(type(i)!=int for i in ids)
            or len(set(ids))!=len(ids)):
        raise ValueError('Выберите компьютеры без повторов')
    known={r['id']:r for r in pcs()}
    if not all(i in known for i in ids):
        raise ValueError('Список изменился. Обновите выбор.')
    return [known[i] for i in ids]

def tmux_command():
    if not os.access('/usr/bin/tmux',os.X_OK):
        raise ValueError('Установите tmux на компьютере администратора.')
    return ['/usr/bin/tmux','-L','orbit-'+secrets.token_hex(10),'-f',str(ROOT/'terminal.conf')]

def setup_grid(cmd,rows,size):
    def tm(*args):
        return subprocess.check_output(cmd+list(args),text=True,stderr=subprocess.PIPE).strip()
    # Build the entire grid before connecting to any remote computer.
    first=tm('new-session','-d','-P','-F','#{pane_id}','-s','orbit','-x',str(size[0]),
             '-y',str(size[1]),'/usr/bin/sleep','120')
    if tm('show-options','-gv','prefix')!='None':
        raise ValueError('Не загружена конфигурация tmux.')
    panes=[first]
    for _ in rows[1:]:
        sizes=tm('list-panes','-F','#{pane_id} #{pane_width} #{pane_height}')
        pane,w,h=max((x.split() for x in sizes.splitlines()),key=lambda x:int(x[1])*int(x[2]))
        panes.append(tm('split-window','-d','-P','-F','#{pane_id}','-t',pane,
                        '-h' if int(w)>2*int(h) else '-v','/usr/bin/sleep','120'))
        tm('select-layout','tiled')
    for pane,r in zip(panes,rows):
        tm('set-option','-p','-t',pane,'@orbit',r['host'])
    tm('select-pane','-t',first)
    for pane,r in zip(panes,rows):
        tm('respawn-pane','-k','-t',pane,*ssh_for(r['host']),'-tt','-e','none','-oBatchMode=yes',
           '-oRemoteCommand=none',r['host'])

def grid(ids):
    rows=targets(ids)
    cmd=tmux_command()
    os.environ.pop('TMUX',None)
    try:
        setup_grid(cmd,rows,shutil.get_terminal_size())
        subprocess.run(cmd+['attach-session','-t','orbit'],check=True)
    finally:
        subprocess.run(cmd+['kill-server'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def multi(ids):
    rows=targets(ids)
    tmux_command()
    launch([sys.executable,str(ROOT/'orbit.py'),'--term',*map(str,ids)])
    with database() as db:
        log(db,'Запрошена группа SSH · '+', '.join(r['host'] for r in rows))

def directory(db):
    return structure.directory(db)

def change_directory(db,d):
    return structure.change_directory(db,d,log)

def structure_name(val):
    return structure.structure_name(val)

def sectors(db):
    return structure.sectors(db)

def change_sector(db,d):
    return structure.change_sector(db,d,pcs,log)

def topology(sites,rows,items):
    return structure.topology(sites,rows,items)

def regroup(db,d):
    return structure.regroup(db,d,log)


def save(db,d,edit=False,allow_host_change=False):
    person=d.get('person',None if edit else '')
    if person is not None:
        if type(person)!=str or len(person)>160 or not person.isprintable():
            raise ValueError('Укажите ФИО в одну строку до 160 символов.')
        person=' '.join(person.split())
    host,label,site=d.get('host'),d.get('label',''),d.get('site')
    if type(label)!=str or len(label)>80 or not label.isprintable():
        raise ValueError('Проверьте адрес, группу и описание')
    label=label.strip()
    if not edit and (host is None or (type(host)==str and not host.strip())) and label:
        host='pending-'+secrets.token_hex(4)
    if (type(site)!=int or not 0<=site<2**31 or not db.execute('SELECT 1 FROM sites WHERE id=?',(site,)).fetchone() or type(host)!=str or
        not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',host)):
        raise ValueError('Проверьте адрес, группу и описание')
    group=' / '.join(db.execute('SELECT org,place FROM sites WHERE id=?',(site,)).fetchone())
    room=d.get('room',None if edit else '')
    if room is not None:
        if type(room)!=str or len(room)>40 or not room.isprintable():
            raise ValueError('Укажите кабинет в одну строку до 40 символов.')
        room=room.strip()
    sector=d.get('sector',0)
    if edit and 'sector' not in d:
        old=db.execute('SELECT sector FROM pc WHERE id=?',(d.get('id'),)).fetchone()
        if old:
            sector=old['sector']
    org=db.execute('SELECT org FROM sites WHERE id=?',(site,)).fetchone()[0]
    if type(sector)!=int or (sector and not any(x['id']==sector and x['org']==org for x in sectors(db))):
        raise ValueError('Выберите сектор этой организации.')
    if edit:
        old=db.execute('SELECT host,pinned,site,sector,is_local FROM pc WHERE id=?',(d.get('id'),)).fetchone()
        if not old:
            raise ValueError('Запись не найдена')
        if old['pinned'] and (old['site']!=site or old['sector']!=sector):
            raise ValueError('ПК закреплён. Снимите замок в разделе «Организации».')
        if old['host']!=host:
            if not allow_host_change or old['is_local']:
                raise ValueError('Изменение адреса SSH недоступно для этой записи.')
            if old['pinned']:
                raise ValueError('ПК закреплён. Снимите замок в разделе «Организации».')
            if re.match(r'^(localhost([.]|$)|127[.]|0[.])',host,re.I):
                raise ValueError('Укажите сетевой адрес удалённого ПК.')
            db.execute("""UPDATE pc SET host=?,room=coalesce(?,room),site=?,sector=?,label=?,person=coalesce(?,person),
                          link='',probed=0,ssh_hint='' WHERE id=?""",
                       (host,room,site,sector,label,person,d.get('id')))
            desk.detach_remote(d.get('id'))
            log(db,old['host']+' → '+host+' · Изменён адрес SSH · '+group)
        else:
            if not db.execute('UPDATE pc SET room=coalesce(?,room),site=?,sector=?,label=?,person=coalesce(?,person) WHERE id=? AND host=?',
                              (room,site,sector,label,person,d.get('id'),host)).rowcount:
                raise ValueError('Запись не найдена')
            log(db,host+' · Карточка изменена · '+group)
    else:
        db.execute('INSERT INTO pc(host,label,site,person,sector,room) VALUES(?,?,?,?,?,?)',(host,label,site,person or '',sector,room or ''))
        log(db,host+' · Добавлен в группу '+group)

def import_csv(path):
    line=1
    try:
        with open(path,encoding='utf-8-sig',newline='') as f, database() as db:
            reader=csv.reader(f,delimiter=';',strict=True)
            if next(reader,None)!=['group','host','label']:
                raise ValueError()
            for line,(group,host,label) in enumerate(reader,2):
                site=next((s['id'] for s in directory(db) if s['code']==group.strip()),None)
                save(db,dict(site=site,host=host.strip(),label=label.strip()))
        print('Добавлено:',line-1)
    except (ValueError,sqlite3.IntegrityError,csv.Error,OSError):
        raise SystemExit(f'Импорт отменён. Проверьте файл, формат и повторы, запись {line}.')

def test_access(pc):
    return _monitor.test_access(pc,_self())

def onboard(d):
    result=doctor.diagnose(DATA,database)
    if not result['ready']:
        raise ValueError('Исправьте ошибки локального учёта и повторите диагностику.')
    t=now()
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT id FROM pc WHERE is_local=1').fetchone()
        data=dict(site=d.get('site'),label=d.get('label',''),host='127.0.0.1')
        if 'room' in d:
            data['room']=d['room']
        if 'sector' in d:
            data['sector']=d['sector']
        if 'person' in d:
            data['person']=d['person']
        if old:
            data['id']=old['id']
            save(db,data,True)
            key=old['id']
        else:
            if db.execute("SELECT id FROM pc WHERE host IN ('127.0.0.1','localhost')").fetchone():
                raise ValueError('В реестре уже есть локальный адрес. Проверьте существующую карточку.')
            save(db,data)
            key=db.execute("SELECT id FROM pc WHERE host='127.0.0.1'").fetchone()[0]
        db.execute("UPDATE pc SET is_local=1,info=?,checked=?,success=?,error='',probed=? WHERE id=?",
                   (json.dumps(result['info']),t,t,t,key))
        log(db,'Локальный компьютер · Сведения обновлены')
    return dict(id=key)

def start_role(role,cfg):
    if role=='server':
        viewers.controller=remote_action
        viewers.console=Handler.load_ui()
        viewers.console['/console']=viewers.console.pop('/')
        access.enable_identity(DATA,SSH)
        receiver.on_ssh_event=wake.set
        def _desk_error(host,summary,detail):
            try:
                with database() as db:
                    record_error(db,'ssh','terminal',host,summary,detail)
            except sqlite3.Error:
                pass
        desk.on_error=_desk_error
        if cfg.get('enabled'):
            try:
                receiver.start(DATA,database,cfg['host'],cfg['port'])
            except (OSError,ValueError):
                receiver.listen_error='Приём HTTPS не запущен. Проверьте адрес интерфейса, порт и сертификат.'
        threading.Thread(target=updates.monitor,args=(stopping,),daemon=True).start()
        threading.Thread(target=legacy.worker,args=(database,SSH,log,stopping),daemon=True).start()
        for fn in (scheduled_sync,monitor):
            threading.Thread(target=fn,daemon=True).start()
    if role=='client':
        threading.Thread(target=receiver.sender,args=(database,stopping),daemon=True).start()


def session_watch():
    while not stopping.wait(5):
        viewers.expire()
        try:
            recheck_groups()
        except sqlite3.Error:
            continue
        with access.lock:
            recovery.expire()
            if access.session and not access.active(access.session):
                access.logout()
                desk.shutdown()


def route(d,key):
    op=d.get('op')
    if op=='recover-start':
        return recovery.start(d,database,log)
    with access.lock:
        with database() as db:
            role,cfg=access.settings(db)
            if op=='role':
                return dict(role=role,authorized=role=='server' and access.active(key),
                            serverTime=now(),retryAfter=max(0,cfg.get('blocked',0)-now()))
            if role=='new' and op=='enroll':
                return access.begin(d.get('login'))
            if role=='new' and op=='create-server':
                result=access.finish(db,d)
                log(db,'Создан администратор панели')
                db.commit()
                start_role('server',{})
                return result
            if role in ('new','client') and op in ('read-invite','pair-client'):
                config=receiver.parse_card(d.get('card'))
                fp=receiver.fingerprint(config['certificate'])
                if cfg.get('grant'):
                    raise ValueError('Перед заменой приглашения удалите доступ SSH на клиенте.')
                offer=enrollment.preview(d['card'].get('ssh'))
                if op=='read-invite':
                    return dict(offer=offer,fingerprint=fp,address=config['host']+':'+str(config['port']),name=config['name'])
                if fp!=d.get('fingerprint'):
                    raise ValueError('Повторно проверьте отпечаток сертификата.')
                if role=='new' and db.execute('SELECT 1 FROM pc LIMIT 1').fetchone():
                    raise ValueError('В этой базе есть реестр. Выберите «Главный сервер», чтобы сохранить доступ.')
                if not receiver.sender_lock.acquire(False):
                    raise ValueError('Дождитесь окончания отправки отчёта.')
                try:
                    if d.get('allowSSH') is True:
                        user,node=enrollment.local()
                        if not offer.get('admin') or d.get('confirmed')!=offer or offer['node']!=enrollment.fingerprint(node):
                            raise ValueError('Заново сверьте отпечатки SSH.')
                        request=dict(admin=offer['admin'],user=user,node=node)
                        try:
                            status=receiver.post(config,collect.inventory(True),request)
                        except (OSError,receiver.http.client.HTTPException):
                            raise ValueError('Не удалось подтвердить SSH через HTTPS. Проверьте сеть и состояние приглашения.')
                        if status!=204:
                            raise ValueError('Сервер отклонил привязку SSH. Запросите новое приглашение.')
                        config.pop('ticket')
                        config['last']=now()
                        line='from="'+config['host']+'",restrict,pty '+request['key']+' orbit-'+secrets.token_hex(8)
                        config['grant']=dict(line=line,**offer)
                    db.execute("INSERT OR REPLACE INTO instance VALUES(1,'client',?)",(json.dumps(config),))
                    db.commit()
                    if config.get('grant'):
                        try:
                            enrollment.edit(line)
                        except (ValueError,OSError) as exc:
                            config.pop('grant')
                            config['sshError']=str(exc)
                            access.store(db,config)
                            db.commit()
                    receiver.last_ok=0
                    receiver.last_result='Ожидается первый отчёт'
                finally:
                    receiver.sender_lock.release()
                if role=='new':
                    start_role('client',config)
                else:
                    receiver.retry.set()
                return {}
            if role=='client' and op=='remove-ssh':
                if not receiver.sender_lock.acquire(False):
                    raise ValueError('Дождитесь окончания отправки отчёта.')
                try:
                    _,cfg=access.settings(db)
                    if cfg.get('grant'):
                        enrollment.edit(cfg['grant']['line'],remove=True)
                        cfg.pop('grant')
                        cfg.pop('ssh_ack',None)
                        cfg.pop('ssh_outcome',None)
                        access.store(db,cfg)
                        db.commit()
                        receiver.retry.set()
                    return {}
                finally:
                    receiver.sender_lock.release()
            if role=='client' and op in ('client-status','send-now'):
                if op=='send-now':
                    receiver.retry.set()
                return dict(grant=cfg.get('grant'),sshError=cfg.get('sshError'),name=cfg['name'],host=cfg['host'],port=cfg['port'],last=cfg.get('last',0),
                            fingerprint=receiver.fingerprint(cfg['certificate']),status=receiver.last_result,version=updates.VERSION)
            if role=='server' and op in ('recover-finish','recover-cancel'):
                result=recovery.complete(d,db,cfg,DATA,log)
                if 'session' in result:
                    desk.shutdown()
                return result
            if role=='server' and op=='login':
                result=access.login(db,cfg,d)
                if 'session' in result:
                    recovery.discard()
                    desk.shutdown()
                log(db,'Вход в панель' if 'session' in result else 'Неудачная попытка входа')
                return result
            if role=='client' and op in ('diagnose','repair-plan','repair-status','repair-apply','configure'):
                return action(d)
            if role!='server' or not access.active(key):
                return dict(locked=True,error='Необходим вход в панель.')
            if op=='touch':
                access.expires=time.monotonic()+900
                return {}
            if op=='logout':
                access.logout()
                desk.shutdown()
                log(db,'Выход из панели')
                return {}
            if op=='update-status':
                return legacy.status(db)
            if op=="migrate-legacy":
                legacy.begin(db,log)
                return {}
            if op=='cancel-legacy':
                legacy.cancel(db,log)
                return {}
            if op in ('update-check','update-all'):
                updates.begin(op=='update-all',d.get('version'))
                return {}
            if updates.restart.is_set() and op not in ('state','desk-close'):
                raise ValueError('NodeHarbor перезапускается.')
            if op in ('export-users','export-staff','import-file'):
                return transfer.process(db,d,cfg['login'],save)
            if op=='enable-network':
                if not db.execute("UPDATE pc SET file_only=0 WHERE id=? AND host=? AND file_only=1",(d.get('id'),d.get('host'))).rowcount:
                    raise ValueError('Обновите карточку.')
                log(db,d['host']+' · Разрешён сетевой опрос')
                wake.set()
                return {}
            if op=='viewer':
                return viewers.manage(db,d,cfg['login'])
            if op=='account':
                cert=DATA/'receiver.crt'
                exp=receiver.cert_expiry(DATA)
                return dict(viewers=viewers.accounts(db),login=cfg['login'],host=cfg.get('host',''),port=cfg.get('port',8443),
                            running=bool(receiver.listener),notice=receiver.listen_error,
                            certExpires=exp,certDaysLeft=int((exp-now())//86400) if exp else None,
                            certIPs=receiver.cert_ips(DATA),interfaces=receiver.local_ipv4s(),
                            fingerprint=receiver.fingerprint(cert.read_text()) if cert.exists() else '',
                            adminFP=enrollment.fingerprint(access.keyinfo(DATA)) if access.keyinfo(DATA) else '',pub=access.keyinfo(DATA),backup=bool(cfg['backup']))
            if op=='renew-cert':
                req_host=str(d.get('host','')).strip()
                target_host=receiver.endpoint(req_host,cfg.get('port',8443))[0] if req_host else cfg.get('host','')
                if not target_host:
                    raise ValueError('Сначала укажите IP сервера.')
                was_running=bool(receiver.listener)
                prev_host,prev_port=cfg.get('host',''),cfg.get('port',8443)
                extra=[i['ip'] for i in receiver.local_ipv4s()]
                if was_running:
                    receiver.stop()
                try:
                    receiver.renew_certificate(DATA,target_host,extra)
                    cfg['host']=target_host
                    access.store(db,cfg)
                finally:
                    if was_running or cfg.get('enabled'):
                        receiver.start(DATA,database,cfg.get('host') or prev_host,prev_port)
                log(db,'Перевыпущен сертификат HTTPS сервера · '+target_host)
                return {}
            if op=='keygen':
                pub=access.generate(DATA,SSH)
                log(db,'Создан ключ SSH администратора')
                return dict(pub=pub)
            if op=='new-password':
                if not secrets.compare_digest(access.password(d.get('current',''),cfg['salt']),cfg['hashed']):
                    raise ValueError('Проверьте текущий пароль.')
                pw=d.get('password')
                if type(pw)!=str or not 12<=len(pw)<=256:
                    raise ValueError('Нужно от 12 до 256 символов.')
                salt=secrets.token_hex(16)
                cfg.update(salt=salt,hashed=access.password(pw,salt))
                access.store(db,cfg)
                log(db,'Администратор сменил пароль')
                return access.issue()
            if op=='rotate-start':
                if not secrets.compare_digest(access.password(d.get('password',''),cfg['salt']),cfg['hashed']):
                    raise ValueError('Проверьте текущий пароль.')
                return access.begin(cfg['login'])
            if op=='rotate-finish':
                if not access.pending or time.monotonic()>=access.pending['until']:
                    raise ValueError('Повторите настройку 2FA.')
                t=now()
                if not access.pyotp.TOTP(access.pending['otp']).verify(str(d.get('code','')),for_time=t):
                    raise ValueError('Проверьте новый код.')
                cfg.update(otp=access.pending['otp'],last=t//30,backup=access.pending['backup'])
                access.pending.clear()
                access.store(db,cfg)
                log(db,'Изменены настройки 2FA')
                return access.issue()
            if op=='listen':
                host,port=receiver.endpoint(d.get('host'),d.get('port'))
                was_running=bool(receiver.listener)
                if was_running and d.get('switch') is not True:
                    raise ValueError('Сначала остановите приём.')
                prev_addr=receiver.listener.server_address if was_running else None
                cert_exists=(DATA/'receiver.crt').is_file() and (DATA/'receiver.key').is_file()
                san_ips=receiver.cert_ips(DATA) if cert_exists else []
                needs_renew=cert_exists and host not in san_ips
                if needs_renew and d.get('replaceCert') is not True:
                    raise ValueError('Сертификат выпущен для другого IP. Подтвердите перевыпуск сертификата под новый адрес.')
                extra=[i['ip'] for i in receiver.local_ipv4s()]
                same_addr=bool(prev_addr and prev_addr==(host,port))
                try:
                    if not same_addr:
                        with socket.socket() as test:
                            test.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                            test.bind((host,port))
                    if needs_renew:
                        receiver.renew_certificate(DATA,host,extra)
                    elif not cert_exists:
                        receiver.make_certificate(DATA,host,extra)
                    if was_running:
                        receiver.stop()
                    try:
                        receiver.start(DATA,database,host,port)
                    except OSError:
                        if was_running and prev_addr:
                            receiver.start(DATA,database,prev_addr[0],prev_addr[1])
                        raise
                except OSError:
                    raise ValueError('Проверьте адрес интерфейса, порт и сертификат.')
                cfg.update(host=host,port=port,enabled=True)
                access.store(db,cfg)
                if needs_renew:
                    log(db,'Сменён IP сервера HTTPS и перевыпущен сертификат · '+host)
                elif was_running:
                    log(db,'Приём HTTPS переключён на '+host+':'+str(port))
                else:
                    log(db,'Включён приём отчётов HTTPS')
                return {}
            if op=='listen-stop':
                receiver.stop()
                cfg['enabled']=False
                access.store(db,cfg)
                log(db,'Приём HTTPS остановлен')
                return {}
            if op in ('invite','revoke'):
                pc=targets([d.get('id')])[0]
                if op=='invite':
                    admin=''
                    if d.get('ssh') is True:
                        admin=enrollment.public(access.keyinfo(DATA) or access.generate(DATA,SSH))
                        if not (DATA/'panel_ed25519').is_file():
                            raise ValueError('Закрытый ключ отсутствует.')
                    result=receiver.invite(db,DATA,pc,admin)
                    log(db,pc['host']+' · Создано приглашение')
                    return result
                db.execute('DELETE FROM agents WHERE pc=?',(pc['id'],))
                desk.detach_remote(pc['id'])
                log(db,pc['host']+' · Привязка HTTPS отозвана')
                return {}
    return action(d)


def check_group(db,group,scope):
    ids=[int(i) for i in group['panes']]
    if not ids:
        return False
    rows=db.execute("""SELECT p.id,p.site,p.sector FROM pc p JOIN agents a ON p.id=a.pc
                       WHERE a.credential IS NOT NULL AND a.node IS NOT NULL AND a.sshuser IS NOT NULL
                       AND p.is_local=0 AND p.file_only=0 AND p.id IN ("""+','.join('?'*len(ids))+')',ids).fetchall()
    return len(rows)==len(ids) and all(viewers.ssh_allowed(scope,r) for r in rows)


def recheck_groups():
    with viewers.guard:
        if not viewers.sessions:
            return
        with database() as db, desk.lock:
            for sid,group in list(desk.groups.items()):
                key=group['owner']
                if key is None:
                    continue
                login=viewers.sessions.get(key,{}).get('login')
                row=db.execute("SELECT scope FROM viewers WHERE login=? AND role='full'",(login,)).fetchone()
                if not row or not check_group(db,group,json.loads(row[0])):
                    desk.close(sid,key)


def scoped_edit(d,scope):
    # Check membership and mutate in the same transaction. No structural changes.
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        data=viewers.filter_inventory(dict(sites=directory(db),rows=pcs(db),sectors=sectors(db)),scope)
        if topology(data['sites'],data['rows'],data['sectors'])!=d.get('revision'):
            raise ValueError('Реестр изменился. Обновите список.')
        known={r['id']:r for r in data['rows']}
        ids=d.get('ids') if d['op']=='bulk-pin' else [d.get('id')]
        if type(ids)!=list or not ids or any(type(i)!=int or i not in known for i in ids):
            raise ValueError('Нет доступа к выбранным ПК.')
        if d['op'] in ('pin','bulk-pin'):
            if type(d.get('pinned'))!=bool:
                raise ValueError('Проверьте положение замка.')
            db.executemany('UPDATE pc SET pinned=? WHERE id=?',[(d['pinned'],i) for i in ids])
            log(db,('Закреплены ПК · ' if d['pinned'] else 'Сняты замки · ')+str(len(ids)))
        else:
            pc=known[ids[0]]
            for field in ('host','site','sector'):
                if d.get(field,pc[field])!=pc[field]:
                    raise ValueError('Изменение размещения недоступно.')
            for field in ('person','room','label'):
                if field in d:
                    pc[field]=d[field]
            save(db,pc,True)
        return {}


def remote_action(d,key,login,scope):
    # Only the local owner can change accounts, SSH destinations and server settings.
    op=d.get('op')
    operator.login=login
    try:
        if op=='state':
            data=viewers.filter_inventory(action(d),scope)
            data['restricted']=scope['sites'] is not None
            for r in data['rows']:
                r['allowSSH']=viewers.ssh_allowed(scope,r) and not r['is_local'] and not r['file_only']
            data['revision']=topology(data['sites'],data['rows'],data['sectors'])
            return data
        if scope['sites'] is not None and op not in ('desk-open','desk-io','desk-close'):
            if op in ('owner','edit','pin','bulk-pin'):
                return scoped_edit(d,scope)
            raise ValueError('При ограниченной видимости структуру меняет владелец.')
        if op=='pc-events':
            if scope['sites'] is not None:
                raise ValueError('При ограниченной видимости журнал скрыт.')
            return action(d)
        if op in ('directory','sector','owner','pin','drop','regroup','reorder','bulk-pin','edit'):
            return action(d)
        if op=='desk-io':
            with database() as db:
                db.execute('BEGIN IMMEDIATE')
                with desk.lock:
                    sid=d.get('sid')
                    group=desk.groups.get(sid)
                    if not group or group['owner']!=key or not check_group(db,group,scope):
                        desk.close(sid,key)
                        raise ValueError('Сеанс завершён. Проверьте права на выбранные ПК.')
                    return desk.exchange(d,key)
        if op=='desk-close':
            desk.close(d.get('sid'),key)
            return {}
        if op!='desk-open' or updates.restart.is_set():
            raise ValueError('Для этого действия нужна локальная панель владельца.')
        ids=d.get('ids')
        if type(ids)!=list or not ids or any(type(i)!=int for i in ids) or len(set(ids))!=len(ids):
            raise ValueError('Проверьте выбор ПК.')
        if len(ids)>16:
            raise ValueError('Выберите до 16 компьютеров.')
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            known={r['id']:r for r in db.execute('SELECT id,host,site,sector FROM pc WHERE is_local=0 AND file_only=0')
                   if viewers.ssh_allowed(scope,r)}
            if not set(ids)<=known.keys():
                raise ValueError('Нет разрешения SSH для одного или нескольких ПК.')
            selected=[known[i] for i in ids]
            args={}
            for pc in selected:
                row=db.execute("""SELECT a.* FROM agents a JOIN pc p ON p.id=a.pc
                    WHERE a.pc=? AND p.host=? AND p.is_local=0 AND a.credential IS NOT NULL
                    AND a.node IS NOT NULL AND a.sshuser IS NOT NULL""",(pc['id'],pc['host'])).fetchone()
                if not row or pc['host'].lower().rstrip('.')=='localhost' or pc['host'].startswith('127.'):
                    raise ValueError('Для удалённого SSH выберите привязанные рабочие ПК с настроенным ключом NodeHarbor.')
                args[pc['host']]=SSH+enrollment.options(DATA,row)
            log(db,'Встроенный SSH · '+', '.join(args))
            desk.shutdown(key)
            return desk.start(selected,args.__getitem__,key)
    finally:
        operator.login=None


def action(d):
    op=d.get('op')
    if op=='repair-plan':
        return repair.preview(DATA,database,d.get('shortcut') is True)
    if op=='repair-status':
        return repair.status()
    if op=='repair-apply':
        return repair.apply(d.get('ticket'),DATA,database,log)
    if op=='diagnose':
        return doctor.diagnose(DATA,database)
    if op=='configure':
        doctor.configure(DATA,d.get('shortcut') is True)
        with database() as db:
            log(db,'Проверены права и настройки локальной установки')
        return doctor.diagnose(DATA,database)
    if op=='onboard':
        return onboard(d)
    if op in ('reorder','bulk-pin'):
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            sites=directory(db)
            rows=pcs(db)
            if topology(sites,rows,sectors(db))!=d.get('revision'):
                raise ValueError('Структура изменилась. Проверьте выбор.')
            if op=='reorder':
                order=d.get('order')
                if (type(order)!=list or any(type(name)!=str for name in order)
                    or len(order)!=len(set(order)) or set(order)!={s['org'] for s in sites}):
                    raise ValueError('Проверьте список организаций.')
                rank={name:i for i,name in enumerate(order)}
                db.executemany('INSERT OR REPLACE INTO site_rank VALUES(?,?)',
                               [(s['id'],rank[s['org']]) for s in sites])
                log(db,'Изменён порядок организаций')
            else:
                ids=d.get('ids')
                if (type(ids)!=list or not ids or type(d.get('pinned'))!=bool
                    or any(type(i)!=int for i in ids) or len(set(ids))!=len(ids)
                    or not set(ids).issubset({r['id'] for r in rows})):
                    raise ValueError('Проверьте выбор ПК.')
                db.executemany('UPDATE pc SET pinned=? WHERE id=?',[(d['pinned'],i) for i in ids])
                log(db,('Закреплены ПК · ' if d['pinned'] else 'Сняты замки · ')+str(len(ids)))
        return {}
    if op=='directory':
        with database() as db:
            change_directory(db,d)
        return {}
    if op=='sector':
        with database() as db:
            change_sector(db,d)
        return {}
    if op in ('owner','pin','drop'):
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            if topology(directory(db),pcs(db),sectors(db))!=d.get('revision'):
                raise ValueError('Реестр изменился. Откройте карточку повторно.')
            row=db.execute('SELECT * FROM pc WHERE id=?',(d.get('id'),)).fetchone()
            if not row:
                raise ValueError('ПК не найден.')
            if op=='pin':
                if type(d.get('pinned'))!=bool:
                    raise ValueError('Проверьте положение замка.')
                db.execute('UPDATE pc SET pinned=? WHERE id=?',(d['pinned'],row['id']))
                log(db,row['host']+(' · ПК закреплён' if d['pinned'] else ' · Замок снят'))
            elif op=='drop':
                if row['pinned']:
                    raise ValueError('Сначала снимите замок.')
                target=dict(row)
                target.update(site=d.get('site'),sector=d.get('sector'))
                save(db,target,True)
                log(db,row['host']+' · Новая площадка № '+str(target['site'])+' · Сектор № '+str(target['sector']))
            else:
                save(db,dict(dict(row),person=d.get('person'),room=d.get('room',row['room'])),True)
        return {}
    if op=='regroup':
        with database() as db:
            return regroup(db,d)
    if op=='pc-events':
        with database() as db:
            pc=db.execute('SELECT host FROM pc WHERE id=?',(d.get('id'),)).fetchone()
            if not pc:
                raise ValueError('ПК не найден.')
            esc=pc['host'].replace('\\','\\\\').replace('%','\\%').replace('_','\\_')
            rows=db.execute("""SELECT * FROM log
                WHERE event LIKE ? ESCAPE '\\' OR event LIKE ? ESCAPE '\\'
                ORDER BY id DESC LIMIT 25""",(esc+' · %','% · '+esc+' · %')).fetchall()
        return dict(events=[dict(r) for r in rows])
    if op=='error-log':
        if getattr(operator,'login',None):
            raise ValueError('Журнал ошибок доступен только владельцу.')
        with database() as db:
            rows=db.execute('SELECT * FROM errors ORDER BY id DESC LIMIT 200').fetchall()
        return dict(errors=[dict(r) for r in rows])
    if op=='error-clear':
        if getattr(operator,'login',None):
            raise ValueError('Журнал ошибок доступен только владельцу.')
        with database() as db:
            db.execute('DELETE FROM errors')
            log(db,'Очищен журнал ошибок')
        return {}
    if op=='state':
        with database() as db:
            db.execute('BEGIN')
            sites=directory(db)
            rows=pcs(db)
            items=sectors(db)
            events=[dict(r) for r in db.execute('SELECT * FROM log ORDER BY id DESC LIMIT 200')]
            err_count=db.execute('SELECT count(*) FROM errors').fetchone()[0]
        exp=receiver.cert_expiry(DATA)
        return dict(revision=topology(sites,rows,items),sectors=items,sites=sites,rows=rows,events=events,
                    errorCount=err_count,
                    server=dict(name=socket.gethostname(),minutes=schedule(),receiving=bool(receiver.listener),
                                tmux=os.access('/usr/bin/tmux',os.X_OK),certExpires=exp,
                                certDaysLeft=int((exp-now())//86400) if exp else None))
    if op=='schedule':
        minutes=d.get('minutes')
        if type(minutes)!=int or minutes not in (0,15,30,60,360,1440):
            raise ValueError('Недопустимый интервал')
        with database() as db:
            db.execute('UPDATE schedule SET minutes=? WHERE id=1',(minutes,))
            log(db,'Плановый сбор · '+(str(minutes)+' мин' if minutes else 'выключен'))
        return {}
    if op=='selected':
        chosen=targets(d.get('ids'))
        sync(chosen)
        current={r['id']:r for r in pcs()}
        return dict(done=sum(1 for r in chosen if r['id'] in current and not current[r['id']]['error']))
    if op=='vpn-preview':
        node,text=d.get('node'),d.get('text')
        if type(node)!=str or not re.fullmatch('[a-fA-F0-9]{8}',node) or type(text)!=str or len(text)>12000:
            raise ValueError('Укажите ID узла из восьми символов и текст ответа до 12 000 знаков.')
        return dict(values=collect.node_data(text,node))
    if op=='vpn-settings':
        pc=targets([d.get('id')])[0]
        node,expected,source=d.get('node'),d.get('expected'),d.get('source')
        if type(node)!=str or (node and not re.fullmatch('[A-Fa-f0-9]{8}',node)) or source not in ('server','pc'):
            raise ValueError('ID узла должен состоять из восьми шестнадцатеричных цифр.')
        if type(expected)!=str or (expected and not collect.address(expected)):
            raise ValueError('Проверьте ожидаемый firewallIp.')
        if expected and not node:
            raise ValueError('Для сверки адреса нужен ID узла.')
        with database() as db:
            if node.upper()!=pc['vpn_id'] or source!=pc['vpn_source']:
                db.execute("UPDATE pc SET vpn_info='{}',vpn_at=0 WHERE id=?",(pc['id'],))
            db.execute('UPDATE pc SET vpn_id=?,vpn_expected=?,vpn_source=? WHERE id=?',
                (node.upper(),collect.address(expected),source,pc['id']))
            log(db,pc['host']+' · Изменены параметры сверки ViPNet')
        return {}
    if op in ('add','edit'):
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            if op=='edit' and 'revision' in d and topology(directory(db),pcs(db),sectors(db))!=d['revision']:
                raise ValueError('Реестр изменился. Откройте карточку повторно.')
            save(db,d,op=='edit',allow_host_change=(op=='edit' and not getattr(operator,'login',None)))
        wake.set()
        return {}
    if op=='desk-open':
        if updates.restart.is_set():
            raise ValueError('Сервер обновляется.')
        selected=targets(d.get('ids'))
        with database() as db:
            log(db,'Встроенный SSH · '+', '.join(r['host'] for r in selected))
        return desk.start(selected,ssh_for)
    if op=='desk-io':
        return desk.exchange(d)
    if op=='desk-close':
        desk.close(d.get('sid'))
        return {}
    if op=='multi':
        multi(d.get('ids'))
        return {}
    rows=pcs()
    if op=='all':
        sync(rows)
        return {}
    pc=next((x for x in rows if x['id']==d.get('id')),None)
    if pc and op in ('probe-now','test-access','fix-ssh') and not pc['is_local'] and not pc['file_only']:
        if op=='fix-ssh':
            if d.get('host')!=pc['host']:
                raise ValueError('Карточка изменилась. Проверьте подключение заново.')
            with database() as db:
                ssh_fix.request(db,DATA,pc,d.get('kind'),log)
            if d['kind']=='client':
                return dict(pending=True,detail='Запрос отправится при следующем отчёте по HTTPS, обычно в течение 5 минут.')
        if op=='test-access':
            result=test_access(pc)
            if result.get('ok') or result['detail'].startswith('SSH-вход прошёл'):
                return result
        else:
            probe(pc)
            with database() as db:
                check=db.execute('SELECT link,ssh_hint FROM pc WHERE id=? AND host=?',(pc['id'],pc['host'])).fetchone()
            if not check:
                raise ValueError('Карточка изменилась. Откройте её заново.')
            if check['link']=='up':
                return dict(ok=True,detail='Вход по SSH работает. Можно открыть терминал.')
            result=dict(ok=False,detail=check['ssh_hint'] or ssh_help.GENERIC)
        if result['detail'].startswith(('Вход отклонён','Ошибка настроек SSH')):
            with database() as db:
                _,step=ssh_fix.plan(db,DATA,pc)
            result.update(step)
        return result
    if pc and op in ('fix-ssh','probe-now'):
        raise ValueError('Для ремонта выберите привязанный рабочий ПК с разрешённым SSH.')
    if pc and op=='test-access':
        return test_access(pc)
    if not pc or op not in ('ssh','check','delete'):
        raise ValueError('Обновите список')
    if op=='check':
        sync([pc])
    else:
        with database() as db:
            if op=='ssh':
                terminal(pc['host'])
                event='Запрошен терминал SSH'
            else:
                if not db.execute('DELETE FROM pc WHERE id=? AND pinned=0',(pc['id'],)).rowcount:
                    raise ValueError('Сначала снимите замок в разделе «Организации».')
                desk.detach_remote(pc['id'])
                event='Удалён из реестра'
            log(db,pc['host']+' · '+event)
    return {}

class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)
    def log_message(self,*args):
        pass
    def reply(self,status,data,mime='application/json'):
        self.send_response(status)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError):
            self.close_connection=True

    @staticmethod
    def load_ui():
        # Keep the application and its interface on the same release until restart.
        files={'/':('index.html','text/html'),'/app.js':('app.js','text/javascript'),'/style.css':('style.css','text/css')}
        for name in ('updates.js','updates.css','transfer.js','roles.js','roles.css','guide.js','guide.css','channel.css','channel.js','setup.css','setup.js','xterm.js','xterm.css','addon-fit.js','desk.js','desk.css'):
            files['/'+name]=(name,'text/css' if name.endswith('.css') else 'text/javascript')
        docs={'/guide.md':'docs/guide.md'}
        for name in ('demo-updates', 'demo-scope', 'demo-admins', 'demo-roles', 'demo-vipnet', 'demo-selection', 'demo-embedded'):
            docs['/guide/'+name+'.png']='docs/images/'+name+'.png'
        assets={url:((ROOT/'static'/name).read_bytes(),mime) for url,(name,mime) in files.items()}
        for url,name in docs.items():
            assets[url]=((ROOT.parent/name).read_bytes(),'image/png' if name.endswith('.png') else 'text/plain')
        return assets

    def do_GET(self):
        if self.headers.get('Host')!=self.server.addr or self.path not in self.server.assets:
            return self.reply(404,b'{}')
        self.reply(200,*self.server.assets[self.path])

    def do_POST(self):
        if (self.path!='/api' or self.headers.get('Host')!=self.server.addr or
            self.headers.get('Origin')!='http://'+self.server.addr or
            not secrets.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+TOKEN).encode())):
            return self.reply(403,b'{}')
        d={}
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=2097152:
                raise ValueError('Размер запроса')
            d=json.loads(self.rfile.read(n))
            if type(d)!=dict:
                raise ValueError('Формат запроса')
            result=route(d,self.headers.get('X-Orbit-Session',''))
        except sqlite3.IntegrityError:
            result={'error':'Этот SSH-адрес уже зарегистрирован'}
        except ValueError as e:
            result={'error':str(e)}
        except Exception as exc:
            try:
                src=str(d.get('op','api')) if isinstance(d,dict) else 'api'
                with database() as db:
                    record_error(db,'system',src,'',type(exc).__name__+': '+str(exc),'')
            except Exception:
                pass
            result={'error':'Ошибка операции. Проверьте доступ к файлам и терминалу.'}
        self.reply(200,json.dumps(result).encode())

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--recover-2fa',action='store_true')
    mode.add_argument('--doctor',action='store_true')
    mode.add_argument('--import-csv')
    mode.add_argument('--term',type=int,nargs='+')
    mode.add_argument('--probe',action='store_true')
    mode.add_argument('--sync',action='store_true')
    mode.add_argument('--headless',action='store_true')
    parser.add_argument('--no-browser',action='store_true')
    args=parser.parse_args()
    if args.recover_2fa:
        try:
            recovery.run(DATA,database,log)
        except (KeyboardInterrupt,EOFError):
            raise SystemExit('Восстановление прервано.')
        except (sqlite3.Error,OSError,ValueError,Warning):
            raise SystemExit('Ошибка проверки терминала, данных или сохранения. Проверьте права и свободное место.')
        raise SystemExit(0)
    try:
        init()
    except (sqlite3.Error,OSError) as exc:
        raise SystemExit('Не удаётся открыть базу. Проверьте права, свободное место и резервную копию. '+str(exc))
    if args.doctor:
        report=doctor.diagnose(DATA,database)
        for test in report['checks']:
            print('✓' if test['ok'] else '!',test['name'],'—',test['detail'])
        raise SystemExit(0 if report['ready'] else 1)
    with database() as db:
        role,cfg=access.settings(db)
    if role=='server':
        access.enable_identity(DATA,SSH)
    if args.headless and role=='new':
        raise SystemExit('Сначала выберите роль в локальной панели.')
    if role!='server' and (args.term or args.import_csv or args.probe or args.sync):
        raise SystemExit('Эта операция доступна только в роли главного сервера.')
    if args.term:
        try:
            grid(args.term)
        except (ValueError,OSError,subprocess.CalledProcessError) as e:
            print('Не удалось открыть сетку. Проверьте tmux и размер окна.',getattr(e,'stderr',None) or str(e))
            if sys.stdin.isatty():
                input('Enter — закрыть')
            raise SystemExit(1)
        raise SystemExit(0)
    if args.import_csv:
        import_csv(args.import_csv)
        raise SystemExit(0)
    if args.probe:
        poll(True)
        raise SystemExit(0)
    if args.sync:
        raise SystemExit(0 if sync(pcs()) else 1)
    instance_lock=(DATA/'process.lock').open('a')
    try:
        if not os.environ.get('ORBIT_SUPERVISED'):
            fcntl.flock(instance_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('NodeHarbor уже работает. Для обновления завершите работу в прежнем терминале клавишами Ctrl+C и снова запустите sh start.sh. Закрытия вкладки недостаточно.')
    if os.environ.get('ORBIT_TRIAL') and (role!=os.environ['ORBIT_TRIAL'] or doctor.integrity()):
        raise SystemExit('Проверка роли или файлов обновления не пройдена.')
    ui=None
    def stop_update():
        stopping.set()
        wake.set()
        receiver.retry.set()
        if ui:
            ui.shutdown()
    def ready():
        fd=os.environ.pop('ORBIT_READY',None)
        if fd:
            os.write(int(fd),b'1')
            os.close(int(fd))
    updates.shutdown=stop_update
    updates.blocked=lambda: bool(desk.groups or repair.progress['busy'])
    start_role(role,cfg)
    if os.environ.get('ORBIT_TRIAL')=='server' and cfg.get('enabled') and not receiver.listener:
        raise SystemExit('Не удалось запустить HTTPS после обновления.')
    threading.Thread(target=desk.reap,args=(stopping,),daemon=True).start()
    threading.Thread(target=session_watch,daemon=True).start()
    if args.headless:
        ready()
        try:
            stopping.wait()
        except KeyboardInterrupt:
            stopping.set()
        receiver.stop()
        raise SystemExit(75 if updates.restart.is_set() else 0)
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.assets=Handler.load_ui()
        server.assets['/collect.py']=((ROOT/'collect.py').read_bytes(),'text/plain')
        server.addr='127.0.0.1:'+str(server.server_port)
        ui=server
        ready()
        url='http://'+server.addr+'/#'+TOKEN
        if args.no_browser or not webbrowser.open(url):
            print(url,flush=True)
        print('NodeHarbor запущена. Для остановки нажмите Ctrl+C.',flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            stopping.set()
            wake.set()
        finally:
            desk.shutdown()
            receiver.stop()

    if updates.restart.is_set():
        raise SystemExit(75)
