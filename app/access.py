"""One local operator. The launch token is separate from the authenticated session."""
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

VENDOR=Path(__file__).resolve().parent/'vendor'
sys.path[:0]=[str(VENDOR/'pyotp-2.9.0-py3-none-any.whl'),str(VENDOR/'segno-1.6.6-py3-none-any.whl')]
import pyotp
import segno

lock=threading.RLock()
pending={}
session=''
expires=0


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def password(value,salt):
    if type(value)!=str or len(value)>256:
        raise ValueError('Недопустимый пароль')
    return hashlib.scrypt(value.encode(),salt=bytes.fromhex(salt),n=2**17,r=8,p=1,maxmem=256*1024**2).hex()


def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS instance(id INTEGER PRIMARY KEY CHECK(id=1), role TEXT NOT NULL, config TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS agents(pc INTEGER PRIMARY KEY, invite TEXT, until INTEGER DEFAULT 0,
        credential TEXT, reported INTEGER DEFAULT 0);
    CREATE TRIGGER IF NOT EXISTS remove_agent AFTER DELETE ON pc BEGIN DELETE FROM agents WHERE pc=OLD.id; END;
    """)
    fields={r['name'] for r in db.execute('PRAGMA table_info(agents)')}
    for field in ('adminpub','sshuser','node','app_version','update_state','peer_ip'):
        if field not in fields:
            db.execute('ALTER TABLE agents ADD COLUMN '+field+' TEXT')
    names={r['name'] for r in db.execute('PRAGMA table_info(pc)')}
    if 'delivery' not in names:
        db.execute("ALTER TABLE pc ADD COLUMN delivery TEXT NOT NULL DEFAULT 'ssh'")


def settings(db):
    row=db.execute('SELECT role,config FROM instance WHERE id=1').fetchone()
    return (row[0],json.loads(row[1])) if row else ('new',{})


def store(db,config):
    db.execute('UPDATE instance SET config=? WHERE id=1',(json.dumps(config),))


def active(key):
    return bool(key and session and time.monotonic()<expires and
                hmac.compare_digest(session.encode(),key.encode()))


def issue():
    global session,expires
    session=secrets.token_urlsafe(36)
    expires=time.monotonic()+900
    return dict(session=session)


def logout():
    global session,expires
    session=''
    expires=0


def begin(name):
    if type(name)!=str or not re.fullmatch(r'[а-яА-ЯёЁA-Za-z0-9._-]{3,48}',name):
        raise ValueError('Логин от 3 до 48 знаков. Используйте буквы, цифры, точку, дефис или подчёркивание.')
    otp=pyotp.random_base32()
    recovery=secrets.token_hex(16)
    pending.clear()
    pending.update(login=name,otp=otp,until=time.monotonic()+600,backup=digest(recovery))
    uri=pyotp.TOTP(otp).provisioning_uri(name=name,issuer_name='NodeHarbor')
    qr=segno.make(uri,micro=False,error='m')
    return dict(secret=otp,recovery=recovery,matrix=[''.join(map(str,row)) for row in qr.matrix])


def finish(db,d):
    if not pending or pending['until']<time.monotonic():
        raise ValueError('Срок настройки истёк. Создайте новый QR-код.')
    pw=d.get('password')
    if not isinstance(pw,str) or not 12<=len(pw)<=256:
        raise ValueError('Пароль должен содержать от 12 до 256 символов.')
    code=str(d.get('code',''))
    moment=int(time.time())
    if not re.fullmatch('[0-9]{6}',code) or not pyotp.TOTP(pending['otp']).verify(code,for_time=moment):
        raise ValueError('Код не подошёл. Сверьте часы и введите текущий код.')
    salt=secrets.token_hex(16)
    cfg=dict(login=pending['login'],otp=pending['otp'],backup=pending['backup'],salt=salt,
             hashed=password(pw,salt),last=moment//30,fail=0,blocked=0)
    db.execute("INSERT INTO instance VALUES(1,'server',?)",(json.dumps(cfg),))
    pending.clear()
    return issue()


def login(db,cfg,d):
    moment=int(time.time())
    if cfg['blocked']>moment:
        return dict(error='Слишком много попыток. Попробуйте через '+str(cfg['blocked']-moment)+' с.')
    code=str(d.get('code','')).strip()
    if not d.get('login') or not d.get('password') or not re.fullmatch(r'(?:[0-9]{6}|[a-f0-9]{32})',code):
        return dict(error='Укажите логин, пароль и полный код. Попытка не засчитана.')
    correct=hmac.compare_digest(password(d.get('password',''),cfg['salt']),cfg['hashed'])
    correct=correct and cfg['login']==d.get('login')
    factor=pyotp.TOTP(cfg['otp'])
    used=next((step for step in (moment//30,moment//30-1,moment//30+1)
               if step>cfg['last'] and re.fullmatch('[0-9]{6}',code)
               and factor.verify(code,for_time=step*30)),None)
    backup=bool(cfg['backup'] and hmac.compare_digest(digest(code),cfg['backup']))
    if not correct or (used is None and not backup):
        cfg['fail']+=1
        if cfg['fail']>=5:
            cfg.update(blocked=moment+60,fail=0)
        store(db,cfg)
        if cfg['blocked']>moment:
            return dict(error='Пять неудачных попыток. Вход приостановлен на минуту.')
        hint='Проверьте логин, раскладку и пароль. Сверьте время телефона с сервером и дождитесь нового кода 2FA.' if len(code)==6 else 'Проверьте логин, пароль и сохранённый резервный код.'
        if cfg['fail']==4:
            hint+=' Ещё одна ошибка вызовет паузу на минуту.'
        return dict(error=hint)
    cfg.update(fail=0,blocked=0)
    if backup:
        cfg['backup']=''
    else:
        cfg['last']=used
    store(db,cfg)
    return dict(**issue(),recovered=backup)


def keyinfo(folder):
    pub=folder/'panel_ed25519.pub'
    if not pub.exists():
        return ''
    return pub.read_text(encoding='ascii').strip()


def enable_identity(folder,ssh):
    path=folder/'panel_ed25519'
    if path.is_file() and str(path) not in ssh:
        ssh.extend(['-i',str(path)])


def generate(folder,ssh):
    path=folder/'panel_ed25519'
    if path.exists() or path.with_suffix('.pub').exists():
        raise ValueError('Ключ уже существует. Замена автоматически не выполняется.')
    try:
        subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','orbit-panel','-f',str(path)],
                       check=True,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
    except (OSError,subprocess.SubprocessError):
        raise ValueError('Не удалось создать Ed25519. Проверьте ssh-keygen и политику ОС.')
    path.chmod(0o600)
    enable_identity(folder,ssh)
    return keyinfo(folder)
