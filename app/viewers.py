"""Role-based, IP-scoped accounts on the HTTPS report listener."""
import ipaddress
import json
import re
import secrets
import threading
import time
from pathlib import Path
import access, desk

controller=None
console={}

guard=threading.RLock()
sessions={}
pending={}


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS viewers(
        login TEXT PRIMARY KEY, ips TEXT NOT NULL, invite TEXT, until INTEGER,
        salt TEXT, hashed TEXT, otp TEXT, last INTEGER DEFAULT 0,
        failures INTEGER DEFAULT 0, blocked INTEGER DEFAULT 0)""")
    if 'role' not in {r[1] for r in db.execute('PRAGMA table_info(viewers)')}:
        db.execute("ALTER TABLE viewers ADD COLUMN role TEXT NOT NULL DEFAULT 'view' CHECK(role IN ('view','full'))")
    if 'scope' not in {r[1] for r in db.execute('PRAGMA table_info(viewers)')}:
        db.execute("""ALTER TABLE viewers ADD COLUMN scope TEXT NOT NULL DEFAULT '{"sites":null,"ssh":null}'""")
    db.execute('CREATE TABLE IF NOT EXISTS site_rank(site INTEGER PRIMARY KEY, pos INTEGER NOT NULL)')


def directory(db):
    return [dict(r) for r in db.execute("""SELECT s.*,coalesce(p.pos,1000000000+s.id) AS pos
        FROM sites s LEFT JOIN site_rank p ON p.site=s.id ORDER BY s.id""")]


def accounts(db):
    return [dict(login=r[0],ips=json.loads(r[1]),active=bool(r[2]),until=r[3],role=r[4],scope=json.loads(r[5]))
            for r in db.execute('SELECT login,ips,hashed,until,role,scope FROM viewers ORDER BY login')]


def visible(scope,pc):
    sites=scope['sites']
    if sites is None:
        return True
    sectors=sites.get(str(pc['site']),[])
    return sectors is None or pc['sector'] in sectors


def ssh_allowed(scope,pc):
    return visible(scope,pc) and (scope['ssh'] is None or pc['id'] in scope['ssh'])


def filter_inventory(data,scope):
    rules=scope['sites']
    if rules is not None:
        data['sites']=[s for s in data['sites'] if str(s['id']) in rules]
        data['rows']=[r for r in data['rows'] if visible(scope,r)]
        allowed={}
        for site in data['sites']:
            parts=rules[str(site['id'])]
            site['unassigned']=parts is None or 0 in parts
            name=site['org']
            if parts is None:
                allowed[name]=None
            elif allowed.setdefault(name,set()) is not None:
                allowed[name].update(parts)
        data['sectors']=[s for s in data['sectors'] if s['org'] in allowed
                         and (allowed[s['org']] is None or s['id'] in allowed[s['org']])]
        if 'events' in data:
            data['events']=[]
    return data


def validate_scope(db,scope,role):
    if type(scope)!=dict or set(scope)!={'sites','ssh'}:
        raise ValueError('Проверьте ограничения доступа.')
    rules=scope['sites']
    if rules is not None:
        sites={str(s['id']):s['org'] for s in directory(db)}
        sectors={r[0]:r[1] for r in db.execute('SELECT x.id,s.org FROM sectors x JOIN sites s ON x.anchor=s.id')}
        if type(rules)!=dict or not rules.keys()<=sites.keys():
            raise ValueError('Обновите список площадок.')
        for site,ids in rules.items():
            if ids is not None and (type(ids)!=list or not ids or any(type(i)!=int or
                    (i!=0 and sectors.get(i)!=sites[site]) for i in ids) or len(ids)!=len(set(ids))):
                raise ValueError('Проверьте выбор секторов.')
    ids=scope['ssh'] if role=='full' else []
    if ids is not None:
        if type(ids)!=list or any(type(i)!=int for i in ids) or len(ids)!=len(set(ids)):
            raise ValueError('Проверьте список SSH.')
        valid={r['id'] for r in db.execute('SELECT id,site,sector FROM pc WHERE is_local=0') if visible(scope,r)}
        if not set(ids)<=valid:
            raise ValueError('Выберите для SSH только видимые рабочие ПК. Если реестр изменился, откройте форму заново.')
    return json.dumps(dict(sites=rules,ssh=ids),sort_keys=True)


def audit(db,event):
    db.execute('INSERT INTO log(at,event) VALUES(?,?)',(int(time.time()),event))


def clear(login=None):
    with guard:
        for records in (sessions,pending):
            for token,r in list(records.items()):
                if login is None or r['login']==login:
                    del records[token]
                    if records is sessions:
                        desk.shutdown(token)


def expire():
    with guard:
        for records in (sessions,pending):
            for token,r in list(records.items()):
                if r['until']<=time.monotonic():
                    del records[token]
                    if records is sessions:
                        desk.shutdown(token)


def manage(db,d,owner,stage=False):
    login=d.get('login')
    mode=d.get('mode')
    if not isinstance(login,str) or not re.fullmatch('[а-яА-ЯёЁA-Za-z0-9._-]{3,48}',login):
        raise ValueError('Логин от 3 до 48 знаков без пробелов.')
    if login.casefold()==owner.casefold():
        raise ValueError('Логин занят владельцем.')
    value=''
    if mode!='delete':
        try:
            ips=list(dict.fromkeys(ipaddress.IPv4Address(s) for s in re.split(r'[,;\s]+',d['ips'].strip())))
            if not 1<=len(ips)<=32 or any(i.is_unspecified or i.is_multicast or int(i)==4294967295 for i in ips):
                raise ValueError()
            value=json.dumps([str(i) for i in ips])
        except (ValueError,TypeError,AttributeError,KeyError):
            raise ValueError('Укажите от 1 до 32 точных IPv4 через запятую. Подсети и маски не принимаются.')
    with guard:
        if not stage:
            db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT role,hashed,scope,invite FROM viewers WHERE login=?',(login,)).fetchone()
        role=d.get('role',old[0] if old else 'view')
        if role not in ('view','full'):
            raise ValueError('Выберите уровень доступа.')
        title='Полный доступ с SSH' if role=='full' else 'Только просмотр'
        if mode!='delete':
            default=json.loads(old[2]) if old else dict(sites=None,ssh=[])
            if old and old[0]=='view':
                default['ssh']=[]
            scope=validate_scope(db,d.get('scope',default),role)
            policy=json.loads(scope)
            title+=(' · Все площадки' if policy['sites'] is None else ' · Площадок '+str(len(policy['sites'])))
            title+=(' · SSH для всех видимых' if policy['ssh'] is None else ' · SSH для ПК '+str(len(policy['ssh'])))
        if mode=='create':
            if any(r['login'].casefold()==login.casefold() for r in accounts(db)):
                raise ValueError('Логин уже занят.')
            if stage:
                db.execute('INSERT INTO viewers(login,ips,until,role,scope) VALUES(?,?,0,?,?)',(login,value,role,scope))
                audit(db,'Импорт без активации · '+login+' · '+title)
                return {}
            code=secrets.token_urlsafe(24)
            until=int(time.time())+900
            db.execute('INSERT INTO viewers(login,ips,invite,until,role,scope) VALUES(?,?,?,?,?,?)',
                       (login,value,access.digest(code),until,role,scope))
            audit(db,'Приглашение · '+login+' · '+title)
            return dict(code=code,until=until)
        if mode=='reinvite':
            if not old or old[1] or role!=old[0] or json.loads(old[2])!=policy:
                raise ValueError('Сначала сохраните права администратора.')
            code=secrets.token_urlsafe(24)
            until=int(time.time())+900
            db.execute('UPDATE viewers SET invite=?,until=? WHERE login=?',(access.digest(code),until,login))
            clear(login)
            audit(db,'Новое приглашение · '+login)
            return dict(code=code,until=until)
        if mode=='delete':
            db.execute('DELETE FROM viewers WHERE login=?',(login,))
            audit(db,'Отозван доступ · '+login)
        elif mode=='edit':
            if old and not old[1] and old[3] and old[0]!=role and role=='full':
                raise ValueError('Приглашение ещё не принято. Для повышения прав отзовите его и создайте новое.')
            if not db.execute('UPDATE viewers SET ips=?,role=?,scope=? WHERE login=?',(value,role,scope,login)).rowcount:
                raise ValueError('Учётная запись не найдена.')
            audit(db,'Настройки доступа · '+login+' · '+title)
        else:
            raise ValueError('Неизвестная операция.')
        clear(login)
        db.commit()
        return {}


def allowed(db,ip):
    return any(ip in r['ips'] and (r['active'] or r['until']>time.time()) for r in accounts(db))


def snapshot(db,scope):
    data=dict(sites=directory(db),
        sectors=[dict(r) for r in db.execute('SELECT x.id,x.name,s.org FROM sectors x JOIN sites s ON s.id=x.anchor')],
        rows=[dict(r) for r in db.execute("""SELECT id,host,label,person,room,site,sector,pinned,
            is_local,link,probed,seen,coalesce(a.reported,0) AS reported,a.credential IS NOT NULL AS paired
            FROM pc LEFT JOIN agents a ON a.pc=pc.id ORDER BY id""")],now=int(time.time()))
    return filter_inventory(data,scope)


def handle(db,ip,d,bearer):
    with guard:
        db.execute('BEGIN IMMEDIATE')
        now=int(time.time())
        expire()
        op=d.get('op')
        denied=(403,{'error':'Доступ запрещён или сеанс завершён.'})
        if op in ('state','logout','touch','panel'):
            key=access.digest(bearer)
            s=sessions.get(key)
            if not s or ip!=s['ip']:
                return denied
            row=db.execute('SELECT ips,role,scope FROM viewers WHERE login=? AND hashed IS NOT NULL',(s['login'],)).fetchone()
            if not row or ip not in json.loads(row[0]):
                return denied
            if op=='panel':
                req=d.get('request')
                if row[1]!='full' or not controller or type(req)!=dict:
                    return denied
                db.commit()
                try:
                    return 200,controller(req,key,s['login'],json.loads(row[2]))
                except ValueError as exc:
                    return 400,dict(error=str(exc))
                except Exception:
                    return 400,dict(error='Не удалось выполнить действие. Проверьте данные и обновите страницу.')
            if op=='logout':
                desk.shutdown(key)
                sessions.pop(key)
                audit(db,'Выход администратора · '+s['login']+' · '+ip)
                return 200,{}
            if op=='touch':
                s['until']=min(s['end'],time.monotonic()+900)
                return 200,{}
            return 200,snapshot(db,json.loads(row[2]))
        if op not in ('activate','finish','login'):
            return denied
        login=d.get('login')
        if type(login)!=str:
            return denied
        row=db.execute('SELECT * FROM viewers WHERE login=?',(login,)).fetchone()
        failure=(403,{'error':'Проверьте доступ, логин и коды. После пяти ошибок подождите минуту.'})
        if not row or ip not in json.loads(row['ips']) or row['blocked']>now:
            return failure
        def fail():
            count=row['failures']+1
            db.execute('UPDATE viewers SET failures=?,blocked=? WHERE login=?',
                       (count%5,now+60 if count>=5 else 0,login))
            audit(db,'Ошибка входа администратора · '+login+' · '+ip)
            return failure
        if op=='activate':
            code=d.get('code')
            if not row['invite'] or row['until']<=now or type(code)!=str or not secrets.compare_digest(access.digest(code),row['invite']):
                return fail()
            otp=access.pyotp.random_base32()
            nonce=secrets.token_urlsafe(32)
            clear(login)
            pending[access.digest(nonce)]=dict(login=login,ip=ip,otp=otp,until=time.monotonic()+300)
            uri=access.pyotp.TOTP(otp).provisioning_uri(name=login,issuer_name='NodeHarbor View')
            matrix=access.segno.make(uri,micro=False,error='m').matrix
            return 200,dict(nonce=nonce,secret=otp,matrix=[''.join(map(str,line)) for line in matrix])
        pw=d.get('password')
        code=d.get('code')
        if type(pw)!=str or not 12<=len(pw)<=256 or type(code)!=str or not re.fullmatch('[0-9]{6}',code):
            return fail()
        if op=='finish':
            challenge=pending.get(access.digest(str(d.get('nonce'))))
            if not challenge or challenge['login']!=login or challenge['ip']!=ip or not row['invite'] or row['until']<=now:
                return fail()
            otp=challenge['otp']
        else:
            if not row['hashed'] or not secrets.compare_digest(access.password(pw,row['salt']),row['hashed']):
                return fail()
            otp=row['otp']
        step=now//30
        if step<=row['last'] or not access.pyotp.TOTP(otp).verify(code,for_time=now):
            return fail()
        if op=='finish':
            salt=secrets.token_hex(16)
            db.execute('UPDATE viewers SET invite=NULL,until=0,salt=?,hashed=?,otp=? WHERE login=?',
                       (salt,access.password(pw,salt),otp,login))
        db.execute('UPDATE viewers SET last=?,failures=0,blocked=0 WHERE login=?',(step,login))
        audit(db,'Вход администратора · '+login+' · '+ip)
        db.commit()
        clear(login)
        token=secrets.token_urlsafe(36)
        sessions[access.digest(token)]=dict(login=login,ip=ip,until=time.monotonic()+900,end=time.monotonic()+28800)
        return 200,dict(session=token,role=row['role'])


def assets():
    root=Path(__file__).parent/'static'
    return {**console,**{path:((root/file).read_bytes(),mime) for path,file,mime in (
        ('/view','view.html','text/html'),('/view.js','view.js','text/javascript'),('/view.css','view.css','text/css'))}}


def dispatch(h):
    def reply(status,data,mime='application/json'):
        if not isinstance(data,bytes):
            data=json.dumps(data).encode()
        h.send_response(status)
        h.send_header('Cache-Control','no-store')
        h.send_header('Referrer-Policy','no-referrer')
        h.send_header('X-Content-Type-Options','nosniff')
        h.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'")
        h.send_header('Content-Type',mime+'; charset=utf-8')
        h.send_header('Content-Length',str(len(data)))
        h.end_headers()
        h.wfile.write(data)
    address='%s:%d'%h.server.server_address
    ip=h.client_address[0]
    if h.headers.get('Host')!=address:
        return reply(403,{})
    with h.server.database() as db:
        if not allowed(db,ip):
            return reply(403,{})
        if h.command=='GET':
            if h.path not in h.server.views:
                return reply(404,{})
            return reply(200,*h.server.views[h.path])
        if (h.path!='/view/api' or h.headers.get('Origin')!='https://'+address
            or h.headers.get('Content-Type')!='application/json' or h.headers.get('Transfer-Encoding')):
            return reply(403,{})
        try:
            size=int(h.headers.get('Content-Length','0'))
            if not 0<size<=131072:
                raise ValueError()
            data=json.loads(h.rfile.read(size))
            if type(data)!=dict:
                raise ValueError()
            auth=h.headers.get('Authorization','')
            status,result=handle(db,ip,data,auth[7:] if auth.startswith('Bearer ') else '')
        except (ValueError,RecursionError,TypeError):
            db.rollback()
            return reply(400,{})
        db.commit()
    reply(status,result)
