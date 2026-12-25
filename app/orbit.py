#!/usr/bin/env python3
"""Multi-user Linux inventory console."""
import ssh_help, legacy, updates, transfer, collect, socket, access, receiver, enrollment, viewers, recovery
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

def record(db,pc,status,t,hint=''):
    # A late result must not overwrite newer evidence.
    old=db.execute('SELECT link,probed FROM pc WHERE id=?',(pc['id'],)).fetchone()
    if not old or old['probed']>t:
        return
    db.execute("""UPDATE pc SET link=?,probed=?,seen=max(seen,?),ssh_hint=? WHERE id=? AND host=?""",
               (status,t,t if status=='up' else 0,hint,pc['id'],pc['host']))
    if old['link']!=status:
        log(db,pc['host']+' · '+(hint or {'up':'В сети','down':'Нет связи','error':'Ошибка SSH'}[status]))

def probe(pc):
    if stopping.is_set():
        return
    if pc.get('is_local'):
        with database() as db:
            db.execute('UPDATE pc SET probed=? WHERE id=?',(now(),pc['id']))
        return
    args=ssh_for(pc['host'])+['-T','-oBatchMode=yes','-oRemoteCommand=none','-oLogLevel=ERROR',
              '-oConnectionAttempts=1',pc['host'],'true']
    try:
        result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE,timeout=12,env=dict(os.environ,LC_ALL='C'))
        status='up' if result.returncode==0 else 'error'
        hint=ssh_help.explain(result.stderr) if result.returncode else ''
        if result.returncode==255 and any(msg in result.stderr.lower() for msg in (
                b'connection timed out',b'no route to host',b'network is unreachable',
                b'connection refused',b'connection to host timed out',b'temporary failure in name resolution',b'connection reset',b'connection closed by')):
            status='down'
    except subprocess.TimeoutExpired:
        status='down'
        hint=ssh_help.explain(b'timed out')
    except OSError:
        status='error'
        hint=ssh_help.explain(b'not installed')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        record(db,pc,status,now(),hint)

def poll(force=False):
    with (DATA/'monitor.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        due=[r for r in pcs() if not r['file_only'] and (force or not 0<=now()-r['probed']<60)]
        due.sort(key=lambda r:r['probed'])
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(probe,due))

def monitor():
    while not stopping.is_set():
        try:
            poll()
        except (OSError,sqlite3.Error,RuntimeError) as err:
            print('Мониторинг:',err,flush=True)
        wake.wait(5)
        wake.clear()

operator=threading.local()

def log(db,event):
    if getattr(operator,'login',None):
        event=operator.login+' · '+event
    db.execute('INSERT INTO log(at,event) VALUES(?,?)',(now(),event))

def pcs(db=None):
    if db is None:
        with database() as conn:
            return pcs(conn)
    result=[dict(r) for r in db.execute('SELECT pc.*,coalesce(agents.reported,0) AS reported,agents.credential IS NOT NULL AS paired,agents.sshuser,agents.node,agents.until AS invited FROM pc LEFT JOIN agents ON pc.id=agents.pc ORDER BY pc.id')]
    for pc in result:
        node=pc.pop('node')
        if node:
            pc['nodeFP']=enrollment.fingerprint(node)
    return result

def execute(host,node=''):
    if node and not re.fullmatch('[a-fA-F0-9]{8}',node):
        raise ValueError('Некорректный ID узла')

    args=ssh_for(host)+['-T','-oBatchMode=yes','-oRemoteCommand=none',host,'/usr/bin/python3 -I - '+(node or 'full')]
    with (ROOT/'collect.py').open('rb') as src, subprocess.Popen(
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
            if type(obj)!=dict or set(obj)!=set(FIELDS) or any(
                    type(v)!=str or len(v)>512 or (v and not v.isprintable()) for v in obj.values()):
                raise ValueError()
            return json.dumps(obj),''
        finally:
            if p.poll() is None:
                p.kill()

vpn_lock=threading.Lock()

def check(pc):
    if pc.get('file_only'):
        return True
    started=time.monotonic()
    node=pc['vpn_id'] if pc['vpn_source']=='pc' else ''
    try:
        if pc.get('is_local'):
            info,error=json.dumps(collect.inventory(True,node)),''
        else:
            info,error=execute(pc['host'],node)
    except (TimeoutError,subprocess.TimeoutExpired):
        info,error=None,'Нет ответа'
    except (ValueError,OSError,RecursionError,subprocess.CalledProcessError):
        info,error=None,'Ошибка отчёта'
    t=now()
    elapsed=round((time.monotonic()-started)*1000)
    vpn=None
    if pc['vpn_source']=='server':
        with vpn_lock:
            vpn=collect.vipnet(pc['vpn_id'])
    elif info:
        obj=json.loads(info)
        vpn={k:obj.get(k,'') for k in collect.VPN}
        if pc['vpn_id'] and vpn['node'] and vpn['node'].upper()!=pc['vpn_id']:
            vpn={'diag':'ID в ответе не совпадает'}
    with database() as db:
        db.execute("""UPDATE pc SET checked=?,error=?,info=coalesce(?,info),
            success=coalesce(?,success),elapsed=coalesce(?,elapsed),received=coalesce(?,received),
            delivery=CASE WHEN ? IS NULL THEN delivery ELSE 'ssh' END
            WHERE id=?""",(t,error,info,t if info else None,elapsed if info else None,
                            len(info.encode()) if info else None,info,pc['id']))
        if vpn is not None:
            db.execute("UPDATE pc SET vpn_info=?,vpn_at=? WHERE id=? AND vpn_id=? AND vpn_source=?",
                       (json.dumps(vpn),now(),pc['id'],pc['vpn_id'],pc['vpn_source']))
        if info and not pc.get('is_local'):
            record(db,pc,'up',t)
        log(db,pc['host']+' · '+(error or 'Сведения обновлены'))
    return not error


def schedule():
    with database() as db:
        return db.execute('SELECT minutes FROM schedule WHERE id=1').fetchone()[0]


def due_sync():
    minutes=schedule()
    if minutes:
        due=[r for r in pcs() if not r['file_only'] and now()-r['checked']>=minutes*60]
        if due:
            sync(due)


def scheduled_sync():
    while not stopping.wait(12):
        try:
            due_sync()
        except (ValueError,OSError,sqlite3.Error) as err:
            print('Плановый сбор:',err,flush=True)


def sync(rows):
    with (DATA/'sync.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Сбор уже выполняется')
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            return all(list(pool.map(check,rows)))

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
    return viewers.directory(db)


def change_directory(db,d):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    selected=next((s for s in sites if s['id']==d.get('id')),None)
    mode=d.get('mode')
    if mode!='create' and not selected:
        raise ValueError('Обновите список площадок.')
    if selected and selected['org']=='Без организации' and mode!='create':
        raise ValueError('Это служебная группа.')
    if mode in ('create','rename'):
        org=structure_name(d.get('org'))
        if org.casefold()=='без организации':
            raise ValueError('Название зарезервировано.')
        if any(s['org'].casefold()==org.casefold() and (mode=='create' or s['org']!=selected['org']) for s in sites):
            raise ValueError('Организация уже есть. Можно добавить к ней площадку.')
    else:
        org=selected['org']
    if mode=='rename':
        db.execute('UPDATE sites SET org=? WHERE org=?',(org,selected['org']))
        log(db,'Организация · '+selected['org']+' → '+org)
        return
    place=structure_name(d.get('place'))
    if any(s['org']==org and s['place'].casefold()==place.casefold() and (mode!='edit' or s!=selected) for s in sites):
        raise ValueError('Такая площадка уже есть у этой организации.')
    if mode=='edit':
        db.execute('UPDATE sites SET place=? WHERE id=?',(place,selected['id']))
        log(db,org+' · Площадка · '+selected['place']+' → '+place)
    elif mode in ('create','add'):
        idx=sites[-1]['id']+1
        db.execute('INSERT INTO sites VALUES(?,?,?,?)',(idx,org,place,'SITE-'+str(idx)))
        log(db,'Добавлено · '+org+' · '+place)
    else:
        raise ValueError('Неизвестная операция.')


def structure_name(val):
    if type(val)!=str or not val.isprintable() or not 1<=len(val.strip())<=60 or '·' in val:
        raise ValueError('Укажите название от 1 до 60 символов без разделителя «·».')
    return ' '.join(val.split())


def sectors(db):
    # The anchor is a stable site ID. Renaming or merging an organization
    # updates its sector membership through the join, regardless of PC location.
    return [dict(s) for s in db.execute("""SELECT x.id,x.name,s.org FROM sectors x
            JOIN sites s ON s.id=x.anchor ORDER BY x.id""")]


def change_sector(db,d):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    items=sectors(db)
    if topology(sites,pcs(db),items)!=d.get('revision'):
        raise ValueError('Структура изменилась. Откройте дерево заново.')
    site=next((s for s in sites if s['id']==d.get('site')),None)
    if not site or site['org']=='Без организации':
        raise ValueError('Выберите организацию.')
    org=site['org']
    current=next((x for x in items if x['id']==d.get('id') and x['org']==org),None)
    mode=d.get('mode')
    if mode!='create' and not current:
        raise ValueError('Сектор не найден.')
    if mode=='delete':
        if db.execute('SELECT 1 FROM pc WHERE sector=?',(current['id'],)).fetchone():
            raise ValueError('Сначала переведите все ПК в другой сектор или выберите «Без сектора».')
        db.execute('DELETE FROM sectors WHERE id=?',(current['id'],))
        log(db,org+' · Удалён пустой сектор · '+current['name'])
        return
    name=structure_name(d.get('name'))
    if name.casefold()=='без сектора' or any(x['org']==org and x['name'].casefold()==name.casefold()
            and (mode=='create' or x!=current) for x in items):
        raise ValueError('Это название занято. Выберите другое.')
    if mode=='create':
        db.execute('INSERT INTO sectors(anchor,name) VALUES(?,?)',(site['id'],name))
        log(db,org+' · Новый сектор · '+name)
    elif mode=='rename':
        db.execute('UPDATE sectors SET name=? WHERE id=?',(name,current['id']))
        log(db,org+' · Сектор · '+current['name']+' → '+name)
    else:
        raise ValueError('Неизвестная операция.')


def topology(sites,rows,items):
    import hashlib
    data=[sites,items,[[r[k] for k in ('id','site','host','label','person','sector','pinned','room')] for r in rows]]
    return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()


def regroup(db,d):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    rows=db.execute('SELECT id,site,host,label,person,sector,pinned,room FROM pc ORDER BY id').fetchall()
    items=sectors(db)
    if topology(sites,rows,items)!=d.get('revision'):
        raise ValueError('Состав реестра изменился. Вернитесь к дереву и проверьте выбор.')
    mode=d.get('mode')
    ids=d.get('ids')
    if not isinstance(ids,list) or not ids or any(type(i)!=int for i in ids) or len(set(ids))!=len(ids):
        raise ValueError('Проверьте выбор.')
    ids=set(ids)
    dest=d.get('dest')
    target=next((s for s in sites if s['id']==dest and type(dest)==int),None)
    apply=d.get('apply') is True
    changes=[]
    if mode!='merge' and any(r['id'] in ids and r['pinned'] for r in rows):
        raise ValueError('Сначала снимите замок с выбранных ПК.')
    if mode=='assign':
        selected=[r for r in rows if r['id'] in ids]
        if len(selected)!=len(ids) or type(dest)!=int:
            raise ValueError('Проверьте выбор ПК и сектора.')
        item=next((s for s in items if s['id']==dest),None)
        if dest and (not item or any(sites[r['site']]['org']!=item['org'] for r in selected)):
            raise ValueError('Сектор должен принадлежать организации всех выбранных ПК.')
        affected=[r for r in selected if r['sector']!=dest]
        if not affected:
            raise ValueError('Все выбранные ПК уже распределены так.')
        title='Сектор · '+(item['name'] if item else 'Без сектора')
        if apply:
            db.executemany('UPDATE pc SET sector=? WHERE id=?',[(dest,r['id']) for r in affected])
            for r in affected:
                log(db,r['host']+' · '+sites[r['site']]['org']+' · '+title)
        return dict(title=title,changes=[],ids=[r['id'] for r in affected])
    if mode=='merge':
        if not target or not ids.issubset({s['id'] for s in sites}):
            raise ValueError('Выберите организации.')
        org=target['org']
        sources={s['org'] for s in sites if s['id'] in ids}
        if org in sources or 'Без организации' in sources or org=='Без организации':
            raise ValueError('Выберите разные организации.')
        if any(r['pinned'] and sites[r['site']]['org'] in sources for r in rows):
            raise ValueError('В присоединяемой организации есть закреплённые ПК. Сначала снимите замки.')
        dest_rank=min(s['pos'] for s in sites if s['org']==org)
        sector_names={x['name'].casefold() for x in items if x['org']==org}
        for x in items:
            if x['org'] not in sources:
                continue
            name=x['name']
            n=1
            while name.casefold() in sector_names:
                n+=1
                suffix=' ('+str(n)+')'
                name=x['name'][:60-len(suffix)].rstrip()+suffix
            sector_names.add(name.casefold())
            changes.append('Сектор · '+x['org']+' · '+x['name']+' → '+org+' · '+name)
            if apply and name!=x['name']:
                db.execute('UPDATE sectors SET name=? WHERE id=?',(name,x['id']))
        taken={s['place'].casefold() for s in sites if s['org']==org}
        moved=set()
        for s in sites:
            if s['org'] not in sources:
                continue
            place=s['place']
            n=1
            while place.casefold() in taken:
                n+=1
                suffix=' ('+str(n)+')'
                place=s['place'][:60-len(suffix)].rstrip()+suffix
            taken.add(place.casefold())
            moved.add(s['id'])
            changes.append(s['org']+' · '+s['place']+' → '+org+' · '+place)
            if apply:
                db.execute('INSERT OR REPLACE INTO site_rank VALUES(?,?)',(s['id'],dest_rank))
                db.execute('UPDATE sites SET org=?,place=? WHERE id=?',(org,place,s['id']))
        affected=[r for r in rows if r['site'] in moved]
        title='Объединить в «'+org+'»'
    elif mode in ('move','split','detach'):
        affected=[r for r in rows if r['id'] in ids]
        if len(affected)!=len(ids):
            raise ValueError('Компьютер не найден.')
        if mode=='split':
            org=structure_name(d.get('org'))
            place=structure_name(d.get('place'))
            if org.casefold()=='без организации' or any(s['org'].casefold()==org.casefold() for s in sites):
                raise ValueError('Название занято. Выберите другую организацию или переместите ПК в существующую.')
            target=None
        elif mode=='detach':
            org,place='Без организации','Не распределены'
            target=next((s for s in sites if s['org']==org),None)
        elif not target:
            raise ValueError('Выберите площадку.')
        if not target:
            idx=sites[-1]['id']+1
            if apply:
                db.execute('INSERT INTO sites VALUES(?,?,?,?)',(idx,org,place,'SITE-'+str(idx)))
        else:
            idx,org,place=target['id'],target['org'],target['place']
        affected=[r for r in affected if r['site']!=idx]
        if not affected:
            raise ValueError('Все выбранные компьютеры уже находятся здесь.')
        title=('Создать и перенести в ' if mode=='split' else 'Перенести в ')+org+' · '+place
        reset=[r for r in affected if r['sector'] and sites[r['site']]['org']!=org]
        if reset:
            changes.append('При смене организации перейдут в «Без сектора» · '+str(len(reset))+' ПК')
        if apply:
            db.executemany('UPDATE pc SET site=?,sector=? WHERE id=?',
                [(idx,r['sector'] if sites[r['site']]['org']==org else 0,r['id']) for r in affected])
    else:
        raise ValueError('Неизвестная операция.')
    if apply:
        log(db,title+' · ПК '+str(len(affected)))
        for change in changes:
            log(db,change)
        for r in affected:
            log(db,r['host']+' · '+sites[r['site']]['org']+' · '+sites[r['site']]['place']+' → '+org+('' if mode=='merge' else ' · '+place))
    return dict(title=title,changes=changes,ids=[r['id'] for r in affected])


def save(db,d,edit=False):
    person=d.get('person',None if edit else '')
    if person is not None:
        if type(person)!=str or len(person)>160 or not person.isprintable():
            raise ValueError('Укажите ФИО в одну строку до 160 символов.')
        person=' '.join(person.split())
    host,label,site=d.get('host'),d.get('label',''),d.get('site')
    if (type(site)!=int or not 0<=site<2**31 or not db.execute('SELECT 1 FROM sites WHERE id=?',(site,)).fetchone() or type(host)!=str or
        not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',host) or
        type(label)!=str or len(label)>80 or not label.isprintable()):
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
        old=db.execute('SELECT pinned,site,sector FROM pc WHERE id=?',(d.get('id'),)).fetchone()
        if old and old['pinned'] and (old['site']!=site or old['sector']!=sector):
            raise ValueError('ПК закреплён. Снимите замок в разделе «Организации».')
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
    host=pc['host']
    args=ssh_for(host)+['-T','-oBatchMode=yes','-oRemoteCommand=none','-oConnectionAttempts=1',host,'true']
    with database() as db:
        log(db,host+' · Диагностика SSH')
    try:
        result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE,timeout=12,env=dict(os.environ,LC_ALL='C'))
    except subprocess.TimeoutExpired:
        return dict(ok=False,detail='Истекло время ожидания. Проверьте маршрут и доступ через ViPNet.')
    except OSError:
        return dict(ok=False,detail='Не удалось запустить клиент /usr/bin/ssh. Проверьте установку OpenSSH.')
    if result.returncode:
        return dict(ok=False,detail=ssh_help.explain(result.stderr))
    try:
        info,error=execute(host)
    except (OSError,ValueError,subprocess.TimeoutExpired,RecursionError):
        info=None
    if not info:
        return dict(ok=False,detail='SSH-вход прошёл. Сбор не удался. Проверьте /usr/bin/python3, доступ к /proc и вывод при входе.')
    return dict(ok=True,detail='Вход по SSH и пробный сбор прошли. Имя в отчёте: '+json.loads(info)['hostname'])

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
                        access.store(db,cfg)
                        db.commit()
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
                return dict(viewers=viewers.accounts(db),login=cfg['login'],host=cfg.get('host',''),port=cfg.get('port',8443),
                            running=bool(receiver.listener),notice=receiver.listen_error,
                            fingerprint=receiver.fingerprint(cert.read_text()) if cert.exists() else '',
                            adminFP=enrollment.fingerprint(access.keyinfo(DATA)) if access.keyinfo(DATA) else '',pub=access.keyinfo(DATA),backup=bool(cfg['backup']))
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
                if cfg.get('host') and host!=cfg['host']:
                    raise ValueError('Сертификат выпущен для другого IP.')
                if receiver.listener:
                    raise ValueError('Сначала остановите приём.')
                try:
                    with socket.socket() as test:
                        test.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                        test.bind((host,port))
                    receiver.make_certificate(DATA,host)
                    receiver.start(DATA,database,host,port)
                except OSError:
                    raise ValueError('Проверьте адрес интерфейса, порт и сертификат.')
                cfg.update(host=host,port=port,enabled=True)
                access.store(db,cfg)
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
    if op=='state':
        with database() as db:
            db.execute('BEGIN')
            sites=directory(db)
            rows=pcs(db)
            items=sectors(db)
            events=[dict(r) for r in db.execute('SELECT * FROM log ORDER BY id DESC LIMIT 200')]
        return dict(revision=topology(sites,rows,items),sectors=items,sites=sites,rows=rows,events=events,server=dict(name=socket.gethostname(),minutes=schedule(),receiving=bool(receiver.listener)))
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
            save(db,d,op=='edit')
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
    if pc and op=='probe-now':
        if pc['is_local'] or pc['file_only']:
            raise ValueError('Проверка SSH для этой записи недоступна.')
        probe(pc)
        with database() as db:
            check=db.execute('SELECT link,ssh_hint FROM pc WHERE id=? AND host=?',(pc['id'],pc['host'])).fetchone()
        if not check:
            raise ValueError('Карточка изменилась. Откройте её заново.')
        return dict(detail='Вход по SSH работает. Можно открыть терминал.' if check['link']=='up' else check['ssh_hint'] or ssh_help.GENERIC)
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
        except Exception:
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
