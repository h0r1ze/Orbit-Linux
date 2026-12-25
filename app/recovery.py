"""Owner TOTP recovery on the local server, via desktop or offline terminal."""
from contextlib import closing
import fcntl
import getpass
import hmac
import io
import os
import pwd
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import threading
import warnings

import access


def require_admin():
    print('Подтвердите права администратора Linux через sudo. NodeHarbor продолжит работу без root.', flush=True)
    try:
        check = subprocess.run(['/usr/bin/sudo','-k','-u','root','--','/usr/bin/id','-u'],
                               stdout=subprocess.PIPE,timeout=120,check=True)
    except (OSError,subprocess.SubprocessError):
        raise SystemExit('Права администратора Linux не подтверждены. Обратитесь к администратору сервера.')
    if check.stdout.strip()!=b'0':
        raise SystemExit('Не удалось подтвердить права администратора Linux.')


def backup(db,folder):
    fd,path=tempfile.mkstemp(prefix='before-2fa-',suffix='.db',dir=folder)
    os.close(fd)
    try:
        with closing(sqlite3.connect(path)) as copy:
            db.backup(copy)
            if copy.execute('PRAGMA quick_check').fetchone()[0]!='ok':
                raise sqlite3.DatabaseError('Ошибка проверки резервной копии')
    except BaseException:
        os.unlink(path)
        raise
    return path


def enroll(login):
    secret=access.pyotp.random_base32()
    totp=access.pyotp.TOTP(secret)
    token=secrets.token_hex(16)
    until=time.monotonic()+600
    block=io.StringIO()
    uri=totp.provisioning_uri(name=login,issuer_name='NodeHarbor')
    access.segno.make(uri,micro=False,error='m').terminal(out=block,compact=True)
    lines=block.getvalue().splitlines()
    cols,height=shutil.get_terminal_size()
    print('\033[?1049h\033[2J\033[H',end='',flush=True)
    try:
        print('Добавьте новую запись NodeHarbor в приложение. Сохраните старую до подтверждения.')
        if height>=len(lines)+10 and cols>max(map(len,lines)):
            print(block.getvalue(),end='')
        else:
            print('Для небольшого окна используйте ручной ввод ключа в приложении.')
        print('Новый ключ для ручного ввода (TOTP, SHA1, 6 цифр, 30 секунд)')
        print(secret)
        print('Сохраните новый резервный код отдельно от пароля. Он показывается один раз.')
        print(token,flush=True)
        if input('Вы сохранили резервный код? [да/нет] ').strip().lower() not in ('да','yes','y'):
            raise SystemExit('Резервный код не подтверждён. Прежняя 2FA сохранена.')
        code=getpass.getpass('Шесть цифр из НОВОЙ записи приложения: ').strip()
        moment=int(time.time())
        if (time.monotonic()>=until or not re.fullmatch('[0-9]{6}',code)
                or not totp.verify(code,for_time=moment)):
            raise SystemExit('Новый код не подтверждён. Сверьте время. Прежняя 2FA сохранена.')
        return secret,access.digest(token),moment//30
    finally:
        print('\033[2J\033[H\033[?1049l',end='',flush=True)


def rotate(db,folder,log):
    role,cfg=access.settings(db)
    if role!='server':
        raise SystemExit('Этот режим доступен только на главном сервере.')
    if cfg['blocked']>time.time():
        raise SystemExit('Временная блокировка. Повторите через %d с.'%(cfg['blocked']-int(time.time())))
    require_admin()
    login=input('Логин владельца NodeHarbor: ').strip()
    password=getpass.getpass('Действующий пароль NodeHarbor: ')
    correct=hmac.compare_digest(access.password(password,cfg['salt']),cfg['hashed'])
    del password
    if not correct or login!=cfg['login']:
        cfg['fail']+=1
        if cfg['fail']>=5:
            cfg.update(fail=0,blocked=int(time.time())+60)
        access.store(db,cfg)
        log(db,'Восстановление 2FA · учётные данные не подтверждены')
        db.commit()
        raise SystemExit('Проверьте логин и пароль NodeHarbor. Прежняя 2FA сохранена.')
    log(db,'Начато локальное восстановление 2FA владельца')
    db.commit()
    new,backup_hash,step=enroll(login)
    path=backup(db,folder)
    print('Защищайте копию базы с прежней 2FA как секрет. Файл',path)
    db.execute('BEGIN IMMEDIATE')
    if access.settings(db)!=(role,cfg):
        raise SystemExit('Настройки изменились. Восстановление отменено.')
    cfg.update(otp=new,backup=backup_hash,last=step,blocked=0,fail=0)
    access.store(db,cfg)
    log(db,'Владелец заменил 2FA локально с подтверждением прав Linux')
    db.commit()
    print('2FA заменена. Запустите sh start.sh и войдите со следующим кодом из новой записи.')


def run(folder,database,log):
    os.umask(0o077)
    if os.getuid()==0 or os.getuid()!=os.geteuid() or any(os.environ.get(k) for k in ('SSH_CONNECTION','SSH_CLIENT','SSH_TTY')):
        raise SystemExit('Используйте обычную учётную запись владельца в локальном терминале сервера.')
    if not all(s.isatty() for s in (sys.stdin,sys.stdout,sys.stderr)):
        raise SystemExit('Запустите восстановление в интерактивном терминале без перенаправления вывода.')
    path=folder/'inventory.db'
    if (str(folder.parents[2])!=pwd.getpwuid(os.getuid()).pw_dir or not path.is_file()
            or folder.is_symlink() or path.is_symlink() or folder.stat().st_uid!=os.getuid()
            or path.stat().st_uid!=os.getuid() or folder.stat().st_mode & 0o077):
        raise SystemExit('Проверьте владельца, расположение и закрытые права каталога данных NodeHarbor.')
    with (folder/'process.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('Остановите NodeHarbor на сервере через Ctrl+C. Закрытия вкладки недостаточно.')
        with warnings.catch_warnings(),database() as db:
            warnings.simplefilter('error',getpass.GetPassWarning)
            rotate(db,folder,log)


# Only the loopback console calls these handlers, with its per-launch bearer.
# No pending recovery is written to the database or shared with normal 2FA setup.
_prompt = threading.Lock()
_flow = {}


def desktop_authorize():
    if (os.getuid()==0 or os.getuid()!=os.geteuid() or
            any(os.environ.get(k) for k in ('SSH_CONNECTION','SSH_CLIENT','SSH_TTY')) or
            not (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))):
        raise ValueError('Откройте NodeHarbor в графической сессии обычного пользователя на главном сервере.')
    try:
        # PID, start time (field 22), UID identify this exact process to polkit.
        with open('/proc/self/stat',encoding='ascii',errors='replace') as f:
            start=f.read().rsplit(')',1)[1].split()[19]
        subject=f'{os.getpid()},{start},{os.getuid()}'
        cmd=['/usr/bin/pkcheck','--action-id','org.freedesktop.policykit.exec','--process',subject]
        def check(args,timeout):
            return subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL,timeout=timeout).returncode
        # A non-interactive grant, including a cached one, is insufficient.
        if check(cmd,10)!=2:
            raise ValueError('Linux не запросил отдельное подтверждение прав. Проверьте политику polkit и графический агент авторизации.')
        status=check(cmd+['--allow-user-interaction'],120)
    except (OSError,subprocess.SubprocessError,IndexError):
        raise ValueError('Не удалось получить подтверждение Linux. Проверьте polkit и повторите в течение двух минут.')
    if status!=0:
        raise ValueError('Подтверждение Linux отменено или отклонено. Прежняя 2FA сохранена.')


def discard():
    _flow.clear()


def expire():
    if _flow and _flow['until']<=time.monotonic():
        discard()


def identity(cfg):
    return tuple(cfg[k] for k in ('login','salt','hashed','otp','backup','last'))


def start(d,database,log):
    if not _prompt.acquire(False):
        raise ValueError('Уже открыто системное подтверждение. Завершите его на сервере.')
    try:
        with access.lock,database() as db:
            role,cfg=access.settings(db)
            if role!='server':
                raise ValueError('Только для владельца главного сервера.')
            if cfg['blocked']>time.time():
                raise ValueError('Временная блокировка. Повторите через %d с.'%(cfg['blocked']-int(time.time())))
            pw=d.pop('password','')
            if not isinstance(pw,str) or not 1<=len(pw)<=256 or not d.get('login'):
                raise ValueError('Введите логин и пароль NodeHarbor.')
            valid=hmac.compare_digest(access.password(pw,cfg['salt']),cfg['hashed'])
            del pw
            if not valid or d['login']!=cfg['login']:
                cfg['fail']+=1
                if cfg['fail']>=5:
                    cfg.update(fail=0,blocked=int(time.time())+60)
                access.store(db,cfg)
                log(db,'Восстановление 2FA · учётные данные не подтверждены')
                return dict(error='Вход приостановлен на минуту.' if cfg['blocked']>time.time() else 'Проверьте логин и пароль NodeHarbor.')
            before=identity(cfg)
            discard()
            log(db,'Восстановление 2FA · запрошено подтверждение Linux')
        # Never hold the panel lock or a DB transaction while the user is in polkit.
        try:
            desktop_authorize()
        except ValueError:
            with database() as db:
                log(db,'Восстановление 2FA · права Linux не подтверждены')
            raise
        with access.lock,database() as db:
            role,cfg=access.settings(db)
            if role!='server' or before!=identity(cfg) or cfg['blocked']>time.time():
                raise ValueError('Состояние входа изменилось. Начните заново.')
            otp=access.pyotp.random_base32()
            token=secrets.token_hex(16)
            nonce=secrets.token_urlsafe(32)
            uri=access.pyotp.TOTP(otp).provisioning_uri(name=cfg['login'],issuer_name='NodeHarbor')
            qr=access.segno.make(uri,micro=False,error='m')
            _flow.update(nonce=access.digest(nonce),owner=before,otp=otp,backup=access.digest(token),
                         until=time.monotonic()+600,tries=5)
            log(db,'Восстановление 2FA · подтверждены права Linux')
            return dict(nonce=nonce,secret=otp,recovery=token,matrix=[''.join(map(str,row)) for row in qr.matrix])
    finally:
        _prompt.release()


def complete(d,db,cfg,folder,log):
    expire()
    nonce=d.get('nonce')
    if not _flow or type(nonce)!=str or not hmac.compare_digest(access.digest(nonce),_flow['nonce']):
        raise ValueError('Запрос недействителен или истёк. Начните восстановление заново.')
    if d['op']=='recover-cancel':
        discard()
        log(db,'Восстановление 2FA отменено владельцем')
        return {}
    if identity(cfg)!=_flow['owner'] or cfg['blocked']>time.time():
        discard()
        raise ValueError('Состояние входа изменилось. Начните заново.')
    moment=int(time.time())
    code=str(d.get('code','')).strip()
    if d.get('saved') is not True:
        raise ValueError('Подтвердите сохранение резервного кода.')
    if (not re.fullmatch('[0-9]{6}',code)
            or not access.pyotp.TOTP(_flow['otp']).verify(code,for_time=moment)):
        _flow['tries']-=1
        if not _flow['tries']:
            discard()
            log(db,'Восстановление 2FA · исчерпаны попытки подтверждения')
            return dict(error='Начните заново. Прежняя 2FA сохранена.')
        return dict(error='Проверьте код из новой записи приложения. Осталось попыток — '+str(_flow['tries']))
    try:
        backup(db,folder)
    except (OSError,sqlite3.Error):
        raise ValueError('Не удалось сохранить резервную копию. Проверьте свободное место. Прежняя 2FA сохранена.')
    db.execute('BEGIN IMMEDIATE')
    if access.settings(db)!=('server',cfg):
        discard()
        raise ValueError('Настройки изменились. Повторите восстановление.')
    cfg.update(otp=_flow['otp'],backup=_flow['backup'],last=moment//30,blocked=0,fail=0)
    access.store(db,cfg)
    log(db,'Владелец заменил 2FA через локальную панель с подтверждением Linux')
    db.commit()
    discard()
    access.pending.clear()
    access.logout()
    return access.issue()
