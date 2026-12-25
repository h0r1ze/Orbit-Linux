"""Local installation and inventory checks. No outbound connections."""
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import socket
import sqlite3
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
LAUNCHER = Path.home()/'.local/share/applications/orbit-linux.desktop'


def collect():
    data = subprocess.run([sys.executable, '-I', str(ROOT/'collect.py')],
                          capture_output=True, timeout=8, check=True)
    return json.loads(data.stdout)


def integrity():
    wrong = []
    for line in (ROOT.parent/'packaging/files.sha256').read_text(encoding='ascii').splitlines():
        digest, name = line.split('  ', 1)
        path = ROOT.parent/name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            wrong.append(name)
    return wrong


def launcher():
    path = str(ROOT.parent/'start.sh')
    if not path.isprintable() or any(c in path for c in '"$%`\\'):
        raise ValueError('Для ярлыка переместите программу в папку без специальных символов.')
    return ('[Desktop Entry]\nType=Application\nName=NodeHarbor Linux\n'
            'Comment=Инвентаризация и SSH\nIcon=utilities-terminal\nTerminal=true\n'
            'Categories=System;\nExec=/bin/sh "'+path+'"\n')


def configure(folder, shortcut):
    if integrity():
        raise ValueError('Сначала распакуйте целую копию программы.')
    db = folder/'inventory.db'
    for path in (folder, db):
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            raise ValueError('Проверьте владельца каталога и базы данных.')
    folder.chmod(0o700)
    db.chmod(0o600)
    if shortcut:
        text = launcher()
        LAUNCHER.parent.mkdir(parents=True, exist_ok=True)
        if LAUNCHER.is_symlink():
            raise ValueError('Путь ярлыка занят ссылкой.')
        if LAUNCHER.exists():
            if LAUNCHER.read_text(encoding='utf8') != text:
                raise ValueError('Ярлык уже существует с другим содержимым. Он не изменён.')
        else:
            with LAUNCHER.open('x', encoding='utf8') as f:
                f.write(text)


def diagnose(folder, database):
    checks = []
    def add(area, name, ok, good, bad):
        checks.append(dict(area=area, name=name, ok=bool(ok), detail=good if ok else bad))
    local, remote, extra = 'Локальный учёт','SSH и управление','Дополнительно'
    add(local,'Linux и Python',sys.platform.startswith('linux') and sys.version_info>=(3,9),
        platform.system()+' · Python '+platform.python_version(),'Нужны Linux и Python 3.9 или новее.')
    try:
        wrong = integrity()
    except (OSError,ValueError):
        wrong = ['files.sha256']
    add(local,'Файлы программы',not wrong,'Контрольные суммы совпадают',
        'Повторно распакуйте архив. Проверьте '+', '.join(wrong))
    try:
        with database() as db:
            clean = db.execute('PRAGMA quick_check(1)').fetchone()[0]=='ok'
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE pc SET label=label WHERE 0')
            db.rollback()
    except sqlite3.Error:
        clean = False
    add(local,'База SQLite',clean,'Структура и доступ на запись проверены',
        'Остановите другие операции, проверьте доступ и резервную копию. База не перезаписывается.')
    try:
        private = all(not path.is_symlink() and path.stat().st_uid==os.getuid()
                      and stat.S_IMODE(path.stat().st_mode)==mode
                      for path,mode in [(folder,0o700),(folder/'inventory.db',0o600)])
    except OSError:
        private=False
    add(local,'Права доступа',private,'Каталог 0700 · база 0600','Выполните настройку прав от владельца базы.')
    info = {}
    if 'app/collect.py' not in wrong and 'files.sha256' not in wrong:
        try:
            info=collect()
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
    add(local,'Пробный сбор',bool(info),'Сведения о системе получены','Проверьте collect.py и доступ к /proc.')
    add(remote,'Клиент OpenSSH',os.access('/usr/bin/ssh',os.X_OK),'Доступен /usr/bin/ssh',
        'Для управления с этого ПК установите клиент OpenSSH из репозитория ОС.')
    try:
        master,slave=pty.openpty()
        os.close(master)
        os.close(slave)
        usable=True
    except OSError:
        usable=False
    add(remote,'Терминалы',usable,'Псевдотерминал создан','Проверьте доступ к /dev/pts.')
    add(remote,'Удалённый сбор',os.access('/usr/bin/python3',os.X_OK),'Доступен /usr/bin/python3',
        'Для опроса этого ПК с другой машины нужен /usr/bin/python3.')
    service = False
    for name in ['sshd.service','ssh.service','ssh.socket','sshd.socket']:
        try:
            if subprocess.run(['/usr/bin/systemctl','is-active','--quiet',name],
                              capture_output=True,timeout=2).returncode==0:
                service=True
                break
        except (OSError,subprocess.TimeoutExpired):
            break
    installed = os.access('/usr/sbin/sshd',os.X_OK)
    add(remote,'Сервер OpenSSH',service,'Служба или сокет активны. Вход проверяется с ПК администратора.',
        ('Проверьте запуск sshd и политику доступа.' if installed else
         'Служба не обнаружена. Для входа с другого ПК проверьте пакет сервера OpenSSH и разрешение ИБ.'))
    add(extra,'Внешний tmux',os.access('/usr/bin/tmux',os.X_OK),'Доступен',
        'Необязателен. Встроенные панели работают без tmux.')
    try:
        shortcut = LAUNCHER.is_file() and LAUNCHER.read_text(encoding='utf8')==launcher()
    except (OSError,ValueError):
        shortcut=False
    return dict(checks=checks,info=info,hostname=socket.gethostname(),shortcut=shortcut,
                at=int(time.time()),ready=all(c['ok'] for c in checks if c['area']==local))
