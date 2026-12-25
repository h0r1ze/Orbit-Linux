"""Local, opt-in SSH enrollment. Only a pinned HTTPS pairing can supply a key."""
import base64
import hashlib
import os
import pwd
import re
import stat
import tempfile
from pathlib import Path

HOST_PUBLIC = Path('/etc/ssh/ssh_host_ed25519_key.pub')


def public(value):
    parts = value.split()
    if len(parts) >= 2 and parts[0] == 'ssh-ed25519' and re.fullmatch('[A-Za-z0-9+/]{68}', parts[1]):
        blob = base64.b64decode(parts[1])
        if blob.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'):
            return ' '.join(parts[:2])
    raise ValueError('Нужен корректный открытый ключ Ed25519.')


def fingerprint(value):
    blob = base64.b64decode(public(value).split()[1])
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def username(value):
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9.-]{0,63}',value) or value == 'root':
        raise ValueError('Для SSH нужна обычная учётная запись Linux.')
    return value


def local():
    user = username(pwd.getpwuid(os.getuid()).pw_name)
    if os.getuid() == 0:
        raise ValueError('Запустите клиент без root.')
    try:
        key = public(HOST_PUBLIC.read_text())
    except OSError:
        raise ValueError('Не найден открытый ключ узла Ed25519. Проверьте OpenSSH Server в самодиагностике.')
    return user, key


def preview(fp):
    if not fp:
        return {}
    if not isinstance(fp,str) or not re.fullmatch('SHA256:[A-Za-z0-9+/]{43}',fp):
        raise ValueError('Ошибка отпечатка SSH.')
    try:
        user, key = local()
        return dict(admin=fp,user=user,node=fingerprint(key))
    except ValueError as e:
        return dict(error=str(e))


def atomic(path, content):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def edit(line, remove=False):
    folder = Path.home()/'.ssh'
    folder.mkdir(mode=0o700,exist_ok=True)
    s = folder.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o022:
        raise ValueError('Проверьте владельца и права ~/.ssh.')
    path = folder/'authorized_keys'
    try:
        s = path.lstat()
    except FileNotFoundError:
        s = None
    if s and (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_nlink != 1
              or s.st_mode & 0o022 or s.st_size > 4194304):
        raise ValueError('Небезопасный или слишком большой файл authorized_keys.')
    data = path.read_bytes() if s else b''
    raw = line.encode('ascii')
    blob = raw.split()[2]
    if remove:
        new = b''.join(x for x in data.splitlines(True) if x.rstrip(b'\r\n') != raw)
        if blob in new:
            raise ValueError('Ключ найден в другой записи. Проверьте authorized_keys вручную.')
        if data == new:
            return
    else:
        if blob in data:
            raise ValueError('Этот ключ уже есть в authorized_keys. Существующие права не изменены.')
        new = data + (b'\n' if data and not data.endswith(b'\n') else b'') + raw + b'\n'
    if (s and (path.lstat().st_ino != s.st_ino or path.lstat().st_ctime_ns != s.st_ctime_ns)) or (not s and os.path.lexists(path)):
        raise ValueError('Файл изменился. Повторите операцию.')
    atomic(path,new)


def options(folder, row):
    alias = 'orbit-pc-'+str(row['pc'])
    path = folder/alias
    content = (alias+' '+public(row['node'])+'\n').encode()
    if not path.is_file() or path.read_bytes()!=content:
        atomic(path,content)
    return ['-l',username(row['sshuser']),'-oIdentitiesOnly=yes','-oHostKeyAlias='+alias,
            '-oUserKnownHostsFile="'+str(path)+'"','-oGlobalKnownHostsFile=/dev/null',
            '-oHostKeyAlgorithms=ssh-ed25519','-oCheckHostIP=no']
