"""Plan and apply limited, local workstation repairs with system authorization."""
import os
import secrets
import subprocess
import threading
import time
from pathlib import Path

import doctor

PKEXEC = '/usr/bin/pkexec'
CTL = '/usr/bin/systemctl'
APT = '/usr/bin/apt-get'
DNF = '/usr/bin/dnf'
UNITS = ('ssh.socket','sshd.socket','ssh.service','sshd.service')
LOCK = threading.Lock()
tickets = {}
progress = {'busy':False,'step':''}


def distribution():
    for path in ('/etc/os-release','/usr/lib/os-release'):
        try:
            for line in Path(path).read_text().splitlines():
                if line.startswith('ID='):
                    return line[3:].strip().strip('"\'').lower()
        except OSError:
            continue
    return ''


def profile(distro):
    if distro in ('redos','rhel','rocky','almalinux','centos','fedora'):
        return DNF,'openssh-clients','sshd.service'
    if distro in ('debian','ubuntu','astra','astralinux','linuxmint'):
        return APT,'openssh-client','ssh.service'
    if distro in ('altlinux','alt','altlinux-kworkstation'):
        return APT,'openssh-clients','sshd.service'
    return None


def available(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def services():
    if not available(CTL) or not Path('/run/systemd/system').is_dir():
        return {}
    result={}
    for name in UNITS:
        try:
            p=subprocess.run([CTL,'show',name,'--property=LoadState,ActiveState,UnitFileState'],
                timeout=4,capture_output=True,text=True,env=dict(os.environ,LC_ALL='C'))
            props=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
            if 'LoadState' not in props:
                return {}
            result[name]=(props['LoadState'],props.get('ActiveState'),props.get('UnitFileState'))
        except (OSError,subprocess.TimeoutExpired):
            return {}
    return result


def preferred(units,default):
    # Prefer the administrator's socket activation mode, including when a service is running.
    for name in UNITS:
        if units.get(name,('','',''))[2]=='enabled' and name.endswith('.socket'):
            return name
    for name in UNITS:
        if units.get(name,('','',''))[1]=='active':
            return name
    for name in UNITS:
        if units.get(name,('','',''))[2]=='enabled':
            return name
    return default


def plan(report, shortcut):
    distro=distribution()
    config=profile(distro)
    issues=[]
    packages=[]
    tasks=[]
    failed=[c['name'] for c in report['checks'] if not c['ok']]
    if 'Файлы программы' in failed or 'База SQLite' in failed:
        return dict(tasks=[],issues=['Сначала восстановите файлы программы или рабочую копию базы.'],system=distro)
    if 'Права доступа' in failed:
        tasks.append(['rights','Закрыть доступ других пользователей к каталогу и базе «NodeHarbor»'])
    if shortcut and not report['shortcut']:
        if doctor.LAUNCHER.exists() or doctor.LAUNCHER.is_symlink():
            issues.append('Уже есть другой ярлык. Его содержимое сохранено.')
        else:
            tasks.append(['shortcut','Создать ярлык «NodeHarbor Linux» в меню'])
    for name in ('Пробный сбор','Терминалы','Linux и Python'):
        if name in failed:
            issues.append(name+' — требуется проверка системы вручную.')
    if not config:
        issues.append('Для этой ОС автоматическая установка пакетов и активация SSH недоступны.')
        return dict(tasks=tasks,issues=issues,system=distro)
    manager,client,default=config
    for path,package in [('/usr/bin/ssh',client),('/usr/bin/python3','python3')]:
        if not available(path):
            packages.append(package)
    units=services()
    unit=preferred(units,default)
    load,active,enabled=units.get(unit,('','',''))
    missing=not available('/usr/sbin/sshd')
    start=None
    if not units:
        issues.append('Нет достоверного ответа systemd. Установка и запуск сервера SSH пропущены.')
    elif load=='masked' or str(enabled).startswith('masked'):
        issues.append('Администратор заблокировал '+unit+'. Блокировка сохранена.')
    elif active=='activating' or active=='deactivating':
        issues.append('SSH меняет состояние. Повторите проверку позже.')
    elif load not in ('loaded','not-found') or (load=='not-found' and not missing):
        issues.append('Не найдена стандартная служба SSH. Проверьте конфигурацию systemd.')
    else:
        if missing:
            packages.append('openssh-server')
        if active!='active' or enabled!='enabled':
            start=unit
    tmux=not available('/usr/bin/tmux')
    if (packages or tmux) and not available(manager):
        issues.append('Не найден менеджер пакетов '+manager+'.')
        packages=[]
        tmux=False
        if missing:
            start=None
    if (packages or start or tmux) and not available(PKEXEC):
        issues.append('Для системных действий нужен pkexec (polkit) и агент авторизации рабочего стола.')
    else:
        if packages:
            tasks.append(['packages','Установить через '+Path(manager).name+': '+', '.join(packages),manager,packages])
        if start:
            tasks.append(['service','Включить SSH и автозапуск · '+start,start])
        if tmux:
            tasks.append(['packages','Установить tmux для внешних окон',manager,['tmux']])
    return dict(tasks=tasks,issues=issues,system=distro)


def preview(folder,database,shortcut):
    p=plan(doctor.diagnose(folder,database),shortcut)
    token=secrets.token_urlsafe(24)
    with LOCK:
        now=time.monotonic()
        for key,(expires,*_) in list(tickets.items()):
            if now>=expires:
                del tickets[key]
        if len(tickets)>=16:
            del tickets[next(iter(tickets))]
        tickets[token]=(now+180,shortcut,p)
    return dict(ticket=token,system=p['system'],issues=p['issues'],
                steps=[t[1] for t in p['tasks']],
                ssh=any(t[0]=='service' or (t[0]=='packages' and 'openssh-server' in t[3]) for t in p['tasks']))


def elevated(args):
    # No shell, browser-supplied arguments, passwords or privileged Python code.
    p=subprocess.run([PKEXEC,'--disable-internal-agent',*args],cwd='/',
                     stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if p.returncode==126:
        raise ValueError('Системное подтверждение отменено.')
    if p.returncode==127:
        raise ValueError('Нет разрешения. Проверьте polkit и графический агент авторизации.')
    if p.returncode:
        reason=('Проверьте службу и журнал systemd.' if args[0]==CTL else
                'Проверьте доступ к репозиториям, подписи и журнал менеджера пакетов.')
        raise ValueError('Системная команда завершилась с кодом '+str(p.returncode)+'. '+reason)


def apply_step(task,folder):
    kind=task[0]
    if kind in ('rights','shortcut'):
        doctor.configure(folder,kind=='shortcut')
    elif kind=='packages':
        manager,packages=task[2:]
        if manager==DNF:
            elevated([DNF,'-y','--setopt=gpgcheck=1','install',*packages])
        elif manager==APT:
            elevated([APT,'-y','--no-remove','install',*packages])
        else:
            raise ValueError('Неизвестный менеджер пакетов.')
    elif kind=='service':
        units=services()
        if not units:
            raise ValueError('Не удалось проверить systemd после установки.')
        unit=preferred(units,task[2])
        load,active,enabled=units[unit]
        if active=='active' and enabled=='enabled':
            return
        if unit!=task[2] or load!='loaded' or str(enabled).startswith('masked'):
            raise ValueError('Изменился способ запуска SSH. Повторите диагностику.')
        elevated([CTL,'enable','--now',unit])
        after=services().get(unit)
        if not after or after[1:]!=('active','enabled'):
            raise ValueError('Проверьте запуск SSH и автозапуск в systemd.')
    else:
        raise ValueError('Неизвестный этап.')


def status():
    with LOCK:
        return progress.copy()


def apply(ticket,folder,database,log):
    with LOCK:
        if progress['busy']:
            raise ValueError('Исправление уже выполняется.')
        request=tickets.pop(ticket,None) if type(ticket)==str else None
        if not request or time.monotonic()>=request[0]:
            raise ValueError('План устарел. Повторите диагностику.')
        progress.update(busy=True,step='Проверяем план…')
    done=[]
    failure=''
    try:
        _,shortcut,expected=request
        current=plan(doctor.diagnose(folder,database),shortcut)
        if expected!=current:
            raise ValueError('Состояние компьютера изменилось. Проверьте новый план.')
        for task in current['tasks']:
            with LOCK:
                progress['step']=task[1]
            with database() as db:
                log(db,'Настройка · '+task[1])
            try:
                apply_step(task,folder)
            except (OSError,ValueError) as exc:
                failure=task[1]+' — '+str(exc)
                break
            done.append(task[1])
        with LOCK:
            progress['step']='Повторная самодиагностика…'
        result=doctor.diagnose(folder,database)
        remaining=plan(result,shortcut)
        with database() as db:
            log(db,'Настройка · '+(failure or 'Завершено этапов: '+str(len(done))))
        return dict(done=done,failure=failure,report=result,
                    pending=remaining['issues']+[t[1] for t in remaining['tasks']])
    finally:
        with LOCK:
            progress.update(busy=False,step='')
