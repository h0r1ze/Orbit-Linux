#!/usr/bin/env python3
"""Interactive terminal menu launcher for NodeHarbor. Standard library only."""
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
import tty

ROOT=Path(__file__).resolve().parents[1]
DATA=Path.home()/'.local/share/orbit-linux'
OPT=Path.home()/'.local/opt/orbit/current'
USER_UNITS=Path.home()/'.config/systemd/user'
ANSI_RE=re.compile(r'\x1b\[[0-9;]*[A-Za-z]')

MAIN_ITEMS=[
    ('group','Основное'),
    ('item','1','Запустить панель в браузере','основной режим (Ctrl+C — стоп)','start'),
    ('item','2','Запустить без открытия браузера','вывести ссылку в терминал','start-nobrowser'),
    ('item','3','Запустить в фоновом режиме','headless без веб-окна','headless'),
    ('item','4','Остановить старые процессы','показать PID и выключить запущенные копии','stop-old'),
    ('item','5','Самодиагностика компьютера','система, SSH и права (без изменений)','doctor'),
    ('item','6','Тестовый запуск в чистом профиле','в /tmp, рабочую базу не трогает','sandbox'),
    ('group','Установка и обслуживание'),
    ('item','7','Установить в профиль','deploy-server.sh → ~/.local/opt/orbit/current','install'),
    ('item','8','Управление фоновой службой','systemd --user: автозапуск, стоп, логи','service'),
    ('item','9','Восстановление 2FA владельца','сброс приложения кодов (нужен sudo)','recover'),
    ('item','0','Выход','закрыть меню','quit'),
]

SERVICE_ITEMS=[
    ('group','Управление службой'),
    ('item','1','Установить и включить автозапуск','скопировать юнит и запустить','svc-enable'),
    ('item','2','Запустить службу','systemctl --user start','svc-start'),
    ('item','3','Остановить службу','systemctl --user stop','svc-stop'),
    ('item','4','Отключить автозапуск','systemctl --user disable --now','svc-disable'),
    ('item','5','Статус и последние логи','status + 25 строк journalctl','svc-status'),
    ('item','6','Назад в главное меню','','back'),
]


class Palette:
    def __init__(self,enabled=True):
        if not enabled:
            self.reset=self.bold=self.dim=self.accent=self.good=self.warn=self.bad=self.sel=''
            return
        term=os.environ.get('TERM','')
        rich='256' in term or bool(os.environ.get('COLORTERM'))
        self.reset='\033[0m'
        self.bold='\033[1m'
        self.dim='\033[38;5;244m' if rich else '\033[2m'
        self.accent='\033[38;5;79m' if rich else '\033[96m'
        self.good='\033[38;5;78m' if rich else '\033[92m'
        self.warn='\033[38;5;214m' if rich else '\033[93m'
        self.bad='\033[38;5;203m' if rich else '\033[91m'
        self.sel='\033[48;5;237m' if rich else '\033[7m'


def strip_ansi(text):
    return ANSI_RE.sub('',text)


def vis_len(text):
    return len(strip_ansi(text))


def clip(text,width):
    if width<=0:
        return ''
    if len(text)<=width:
        return text
    return text[:max(0,width-1)]+'…' if width>1 else text[:1]


def pad(text,width):
    extra=width-vis_len(text)
    return text+(' '*extra if extra>0 else '')


def os_label():
    for path in ('/etc/os-release','/usr/lib/os-release'):
        try:
            for line in Path(path).read_text(encoding='utf8',errors='replace').splitlines():
                if line.startswith('PRETTY_NAME='):
                    val=line.split('=',1)[1].strip().strip('"\'')
                    return re.sub(r'\s*\([^)]*\)','',val).strip() or val
        except OSError:
            continue
    return 'Linux'


def ancestors():
    excluded={os.getpid()}
    pid=os.getpid()
    for _ in range(32):
        try:
            for line in Path(f'/proc/{pid}/status').read_text(encoding='ascii',errors='ignore').splitlines():
                if line.startswith('PPid:'):
                    parent=int(line.split()[1])
                    if parent<=1 or parent in excluded:
                        return excluded
                    excluded.add(parent)
                    pid=parent
                    break
            else:
                return excluded
        except (OSError,ValueError,IndexError):
            return excluded
    return excluded


def find_processes(home_dir=None):
    target_home=Path(home_dir).resolve() if home_dir else Path.home().resolve()
    excluded=ancestors()
    uid=os.getuid()
    found=[]
    try:
        entries=list(Path('/proc').iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid=int(entry.name)
        if pid in excluded:
            continue
        try:
            if entry.stat().st_uid!=uid:
                continue
            raw_cmd=(entry/'cmdline').read_bytes()
            if not raw_cmd:
                continue
            argv=[x.decode('utf8',errors='replace') for x in raw_cmd.split(b'\0') if x]
            if not argv or not os.path.basename(argv[0]).lower().startswith('python'):
                continue
            if any(a in ('--doctor','--term','--import-csv','--recover-2fa') for a in argv):
                continue
            if any(os.path.basename(a)=='launcher_tui.py' for a in argv):
                continue
            role=''
            script=''
            for arg in argv[1:]:
                norm=arg.replace('\\','/')
                base=os.path.basename(norm)
                if base=='supervisor.py' and (norm==base or norm.endswith('/app/supervisor.py') or norm=='app/supervisor.py'):
                    role='supervisor'
                    script=arg
                    break
                if base=='orbit.py' and (norm==base or norm.endswith('/app/orbit.py') or norm=='app/orbit.py'):
                    role='orbit'
                    script=arg
                    break
            if not role:
                continue
            raw_env=(entry/'environ').read_bytes()
            home_val=''
            for item in raw_env.split(b'\0'):
                if item.startswith(b'HOME='):
                    home_val=item[5:].decode('utf8',errors='replace')
                    break
            if not home_val or Path(home_val).resolve()!=target_home:
                continue
            found.append(dict(pid=pid,role=role,script=script,cmd=' '.join(argv)))
        except OSError:
            continue
    found.sort(key=lambda p:(0 if p['role']=='supervisor' else 1,p['pid']))
    return found


def _signal_targets(targets,sig,uid):
    sent=[]
    for proc in targets:
        pid=proc['pid']
        try:
            if Path(f'/proc/{pid}').stat().st_uid!=uid:
                continue
            os.kill(pid,sig)
            sent.append(pid)
        except OSError:
            continue
    return sent


def _wait_gone(home_dir,data_dir,timeout):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        alive=find_processes(home_dir)
        if not alive and (data_dir is None or not lock_busy(data_dir)):
            return []
        time.sleep(0.15)
    return find_processes(home_dir)


def stop_processes(home_dir=None,data_dir=None,include_systemd=True):
    target_home=Path(home_dir).resolve() if home_dir else Path.home().resolve()
    if data_dir is None:
        data_dir=target_home/'.local/share/orbit-linux'
    stopped_units=[]
    if include_systemd and target_home==Path.home().resolve() and shutil.which('systemctl'):
        for unit in ('orbit-server.service','orbit-client.service'):
            _,active,_=unit_state(unit)
            if active:
                rc=subprocess.run(['systemctl','--user','stop',unit],
                                  stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL,timeout=15).returncode
                if rc==0:
                    stopped_units.append(unit)
    uid=os.getuid()
    initial=find_processes(target_home)
    seen_pids={p['pid'] for p in initial}
    if initial:
        supervisors=[p for p in initial if p['role']=='supervisor']
        _signal_targets(supervisors or initial,signal.SIGINT,uid)
        remaining=_wait_gone(target_home,data_dir,4.0)
        if remaining:
            seen_pids.update(p['pid'] for p in remaining)
            _signal_targets(remaining,signal.SIGTERM,uid)
            remaining=_wait_gone(target_home,data_dir,2.0)
        if remaining:
            seen_pids.update(p['pid'] for p in remaining)
            _signal_targets(remaining,signal.SIGKILL,uid)
            remaining=_wait_gone(target_home,data_dir,1.0)
    else:
        remaining=[]
    remaining_pids={p['pid'] for p in remaining}
    stopped_pids=sorted(seen_pids-remaining_pids)
    return stopped_pids,sorted(remaining_pids),stopped_units


def unit_state(unit):
    if not unit or not shutil.which('systemctl'):
        return False,False,False
    installed=(USER_UNITS/unit).is_file()
    try:
        out=subprocess.run(['systemctl','--user','show',unit,'--property=ActiveState,UnitFileState'],
                           stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=1.2,
                           env=dict(os.environ,LC_ALL='C')).stdout
        props=dict(line.split('=',1) for line in out.splitlines() if '=' in line)
        active=props.get('ActiveState')=='active'
        enabled=props.get('UnitFileState')=='enabled'
        return installed,active,enabled
    except (OSError,subprocess.SubprocessError):
        return installed,False,False


def lock_busy(data_dir):
    lock_file=data_dir/'process.lock'
    if not lock_file.is_file():
        return False
    try:
        with lock_file.open('r') as f:
            try:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(f,fcntl.LOCK_UN)
            return False
    except OSError:
        return False


def collect_status(root=ROOT,data_dir=None):
    if data_dir is None:
        data_dir=Path.home()/'.local/share/orbit-linux'
    ver_file=root/'app/VERSION'
    try:
        version=ver_file.read_text(encoding='utf8').strip()
    except OSError:
        version='?'
    role='new'
    role_label='не выбрана'
    db_summary='новая установка'
    db_file=data_dir/'inventory.db'
    if db_file.is_file():
        try:
            with closing(sqlite3.connect(db_file.as_uri()+'?mode=ro',uri=True,timeout=1.5)) as db:
                row=db.execute('SELECT role,config FROM instance WHERE id=1').fetchone()
                if row:
                    role=row[0]
                    cfg=json.loads(row[1]) if row[1] else {}
                    if role=='server':
                        role_label='Главный сервер'
                        pc_count=db.execute('SELECT COUNT(*) FROM pc').fetchone()[0]
                        https='HTTPS вкл' if cfg.get('enabled') else 'HTTPS выкл'
                        db_summary=f'ПК: {pc_count} · {https}'
                    elif role=='client':
                        role_label='Клиент'
                        target=f"{cfg.get('host','?')}:{cfg.get('port','?')}"
                        ssh_mode='SSH вкл' if cfg.get('grant') else 'отчёты'
                        db_summary=f'→ {target} ({ssh_mode})'
                    else:
                        role_label=role
                        db_summary='профиль найден'
        except (sqlite3.Error,ValueError,OSError):
            db_summary='не удалось прочитать'
    unit='orbit-server.service' if role=='server' else ('orbit-client.service' if role=='client' else '')
    svc_installed,svc_active,svc_enabled=unit_state(unit)
    home_guess=data_dir.parents[2] if len(data_dir.parents)>=3 and data_dir.parts[-3:]==('.local','share','orbit-linux') else Path.home()
    pids=[p['pid'] for p in find_processes(home_guess)]
    return dict(
        version=version,
        os_name=os_label(),
        role=role,
        role_label=role_label,
        db_summary=db_summary,
        running=lock_busy(data_dir),
        pids=pids,
        service_unit=unit,
        service_installed=svc_installed,
        service_active=svc_active,
        service_enabled=svc_enabled,
        installed=(Path.home()/'.local/opt/orbit/current/start.sh').is_file(),
    )


def render_menu(status,items,selected,width=80,subtitle=None,color=True):
    p=Palette(color)
    box_w=max(64,min(86,width-2))
    inner=box_w-2
    def line(left_raw,right_raw='',left_plain='',right_plain=''):
        lp=left_plain or strip_ansi(left_raw)
        rp=right_plain or strip_ansi(right_raw)
        space=inner-2-len(lp)-len(rp)
        if space<2:
            avail=max(1,inner-2-len(rp)-2)
            left_raw=p.reset+clip(lp,avail)
            lp=strip_ansi(left_raw)
            space=max(1,inner-2-len(lp)-len(rp))
        body=' '+left_raw+(' '*space)+right_raw+' '
        return f'{p.accent}│{p.reset}'+pad(body,inner)+f'{p.accent}│{p.reset}'

    title_left=f'{p.good}●{p.reset} {p.accent}{p.bold}NODEHARBOR{p.reset}  {p.dim}v{status["version"]}{p.reset}'
    title_right=f'{p.bold}{clip(status["os_name"],24)}{p.reset}'
    role_col=p.good if status['role']!='new' else p.warn
    role_raw=f'{p.dim}Роль:{p.reset}     {role_col}{clip(status["role_label"],22)}{p.reset}'
    db_raw=f'{p.dim}База:{p.reset} {clip(status["db_summary"],28)}'
    pids=status.get('pids',[])
    if status['running'] or pids:
        suffix=f' (PID {pids[0]})' if len(pids)==1 else (f' ({len(pids)})' if pids else '')
        proc_raw=f'{p.dim}Процесс:{p.reset}  {p.good}● работает{suffix}{p.reset}'
    else:
        proc_raw=f'{p.dim}Процесс:{p.reset}  {p.dim}○ остановлен{p.reset}'
    if not status['service_unit']:
        svc_raw=f'{p.dim}Служба:{p.reset} {p.dim}не настроена{p.reset}'
    elif status['service_active']:
        svc_raw=f'{p.dim}Служба:{p.reset} {p.good}● {clip(status["service_unit"],22)}{p.reset}'
    elif status['service_enabled']:
        svc_raw=f'{p.dim}Служба:{p.reset} {p.warn}▲ автозапуск (стоп){p.reset}'
    elif status['service_installed']:
        svc_raw=f'{p.dim}Служба:{p.reset} {p.dim}○ установлена (стоп){p.reset}'
    else:
        svc_raw=f'{p.dim}Служба:{p.reset} {p.dim}○ выключена{p.reset}'

    lines=[
        f'{p.accent}╭'+'─'*inner+f'╮{p.reset}',
        line(title_left,title_right),
        f'{p.accent}├'+'─'*inner+f'┤{p.reset}',
        line(role_raw,db_raw),
        line(proc_raw,svc_raw),
        f'{p.accent}╰'+'─'*inner+f'╯{p.reset}',
        '',
    ]
    if subtitle:
        lines.append(f'  {p.accent}{p.bold}{clip(subtitle,box_w-4)}{p.reset}')
        lines.append('')
    action_idx=0
    for entry in items:
        if entry[0]=='group':
            if action_idx:
                lines.append('')
            lines.append(f'  {p.dim}{entry[1]}{p.reset}')
            continue
        _,num,label,hint,_=entry
        active=(action_idx==selected)
        marker=f'{p.good}▸{p.reset}' if active else ' '
        prefix=f'{marker} {num}  '
        hint_space=box_w-6-len(label)-4
        shown_hint=clip(hint,max(0,hint_space)) if hint and hint_space>=8 else ''
        if active:
            raw_text=f' {prefix}{p.good}{p.bold}{label}{p.reset}'+(f'   {p.reset}{shown_hint}' if shown_hint else '')
            lines.append(f'{p.sel}'+pad(raw_text,box_w)+f'{p.reset}')
        else:
            raw_text=f' {prefix}{label}'+(f'   {p.dim}{shown_hint}{p.reset}' if shown_hint else '')
            lines.append(pad(raw_text,box_w))
        action_idx+=1
    lines.append('')
    keys_hint='1-9, 0' if any(e[0]=='item' and e[1]=='0' for e in items) else f'1-{action_idx}'
    hotkeys=f'  {p.dim}[↑/↓]{p.reset} выбор   {p.dim}[Enter]{p.reset} открыть   {p.dim}[{keys_hint}]{p.reset} быстро   {p.dim}[r]{p.reset} обновить   {p.dim}[q]{p.reset} выход'
    lines.append(hotkeys)
    return '\n'.join(lines)


def read_key(fd):
    data=os.read(fd,1)
    if not data:
        return 'quit'
    ch=data.decode('latin1')
    if ch in ('\r','\n',' '):
        return 'enter'
    if ch=='\x03':
        return 'ctrl-c'
    if ch in ('q','Q'):
        return 'quit'
    if ch in ('r','R'):
        return 'refresh'
    if ch=='k':
        return 'up'
    if ch=='j':
        return 'down'
    if ch.isdigit():
        return ch
    if ch=='\x1b':
        if not select.select([fd],[],[],0.06)[0]:
            return 'esc'
        seq=os.read(fd,16).decode('latin1',errors='ignore')
        if seq.startswith(('[A','OA')):
            return 'up'
        if seq.startswith(('[B','OB')):
            return 'down'
        return 'other'
    return 'other'


def ask_yes_no(prompt,default=True):
    suffix='[Y/n]' if default else '[y/N]'
    try:
        answer=input(f'{prompt} {suffix} ').strip().lower()
    except (EOFError,KeyboardInterrupt):
        print()
        return False
    if not answer:
        return default
    return answer in ('y','yes','д','да')


def pause(message='Enter — вернуться в меню '):
    try:
        input('\n'+message)
    except (EOFError,KeyboardInterrupt):
        print()


def choose_from_menu(items,status_fn,subtitle=None):
    actions=[e for e in items if e[0]=='item']
    selected=0
    resized=[False]
    def on_winch(*_):
        resized[0]=True
    old_sig=signal.signal(signal.SIGWINCH,on_winch)
    fd=sys.stdin.fileno()
    old_term=termios.tcgetattr(fd)
    color=not os.environ.get('NO_COLOR')
    try:
        tty.setraw(fd)
        sys.stdout.write('\033[?25l')
        sys.stdout.flush()
        while True:
            st=status_fn()
            width=shutil.get_terminal_size((80,24)).columns
            screen=render_menu(st,items,selected,width=width,subtitle=subtitle,color=color)
            sys.stdout.write('\033[2J\033[H'+screen.replace('\n','\r\n'))
            sys.stdout.flush()
            while True:
                if resized[0]:
                    resized[0]=False
                    break
                r,_,_=select.select([fd],[],[],0.25)
                if not r:
                    continue
                key=read_key(fd)
                if key=='up':
                    selected=(selected-1)%len(actions)
                    break
                if key=='down':
                    selected=(selected+1)%len(actions)
                    break
                if key=='refresh':
                    break
                if key=='enter':
                    return actions[selected][4]
                if key in ('quit','esc','ctrl-c'):
                    return 'quit'
                if key.isdigit():
                    for entry in actions:
                        if entry[1]==key:
                            return entry[4]
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old_term)
        sys.stdout.write('\033[?25h\033[0m\n')
        sys.stdout.flush()
        signal.signal(signal.SIGWINCH,old_sig)


def clear_with_header(title):
    sys.stdout.write('\033[2J\033[H')
    p=Palette(not os.environ.get('NO_COLOR'))
    print(f'{p.accent}{p.bold}● {title}{p.reset}\n')
    sys.stdout.flush()


def run_command(cmd,env=None,cwd=ROOT):
    try:
        return subprocess.run(cmd,cwd=cwd,env=env).returncode
    except KeyboardInterrupt:
        print()
        return 130
    except OSError as exc:
        print(f'Ошибка запуска: {exc}')
        return 1


def maybe_pause_service(st):
    if st['service_active'] and st['service_unit']:
        if not ask_yes_no(f"Фоновая служба {st['service_unit']} сейчас работает. Остановить её временно?",default=True):
            print('Запуск отменён.')
            return None,False
        rc=run_command(['systemctl','--user','stop',st['service_unit']])
        if rc!=0:
            print('Не удалось остановить службу. Проверьте systemctl --user status.')
            return None,False
        return st['service_unit'],True
    procs=find_processes()
    if st['running'] or procs:
        if procs:
            print('Обнаружены запущенные процессы NodeHarbor:')
            for proc in procs:
                print(f"  PID {proc['pid']}  [{proc['role']}]  {clip(proc['cmd'],68)}")
            if ask_yes_no('\nОстановить старые процессы и продолжить запуск?',default=True):
                stopped,remaining,units=stop_processes()
                if remaining:
                    print(f"Не удалось остановить PID: {', '.join(map(str,remaining))}")
                    return None,False
                print(f"Остановлено PID: {', '.join(map(str,stopped))}\n")
                return None,True
            print('Запуск отменён.')
            return None,False
        print('Файл блокировки process.lock занят другим процессом.')
        print('Остановите прежнюю копию (Ctrl+C) и повторите запуск.')
        return None,False
    return None,True


def run_stop_old():
    clear_with_header('Остановка старых процессов NodeHarbor')
    st=collect_status()
    procs=find_processes()
    active_units=[]
    if shutil.which('systemctl'):
        for unit in ('orbit-server.service','orbit-client.service'):
            _,active,_=unit_state(unit)
            if active:
                active_units.append(unit)
    if not procs and not active_units and not st['running']:
        print('Запущенных процессов NodeHarbor не найдено.')
        pause()
        return
    if active_units:
        print(f"Активные службы systemd: {', '.join(active_units)}")
    if procs:
        print('Найденные процессы:')
        for proc in procs:
            print(f"  PID {proc['pid']}  [{proc['role']}]  {clip(proc['cmd'],68)}")
    elif st['running']:
        print('Внимание: process.lock занят, но подходящие процессы в /proc не найдены.')
    if not ask_yes_no('\nОстановить все найденные процессы?',default=True):
        print('Отменено.')
        pause()
        return
    stopped,remaining,units=stop_processes()
    if units:
        print(f"Остановлены службы: {', '.join(units)}")
    if stopped:
        print(f"Остановлены процессы (PID): {', '.join(map(str,stopped))}")
    if remaining:
        print(f"Остались запущенными (PID): {', '.join(map(str,remaining))}")
    elif not lock_busy(DATA):
        print('Готово. Все процессы NodeHarbor остановлены.')
    else:
        print('Предупреждение: process.lock всё ещё занят. Проверьте процессы вручную.')
    pause()


def run_supervisor(args,title,check_service=True):
    st=collect_status()
    clear_with_header(title)
    paused_unit=None
    if check_service:
        paused_unit,ok=maybe_pause_service(st)
        if not ok:
            pause()
            return
    try:
        rc=run_command([sys.executable,'-B',str(ROOT/'app/supervisor.py'),*args])
        if rc not in (0,130):
            print(f'\nПроцесс завершился с кодом {rc}.')
    finally:
        if paused_unit and ask_yes_no(f'\nЗапустить фоновую службу {paused_unit} обратно?',default=True):
            run_command(['systemctl','--user','start',paused_unit])
    pause()


def run_install():
    clear_with_header('Установка NodeHarbor в профиль (~/.local/opt/orbit/current)')
    print('Скрипт проверит контрольные суммы и скопирует программу без удаления базы и ключей.')
    if ask_yes_no('Выполнить установку?',default=True):
        rc=run_command(['/bin/sh',str(ROOT/'deploy-server.sh'),'--install-only'])
        print('\nГотово.' if rc==0 else f'\nУстановка завершилась с кодом {rc}.')
    else:
        print('Отменено.')
    pause()


def run_sandbox():
    clear_with_header('Тестовый запуск в чистом профиле (/tmp)')
    tmp=tempfile.mkdtemp(prefix='nodeharbor-test-')
    print(f'Временный каталог HOME: {tmp}')
    print('Рабочая база в ~/.local/share/orbit-linux не затрагивается.\n')
    try:
        run_command([sys.executable,'-B',str(ROOT/'app/supervisor.py')],env=dict(os.environ,HOME=tmp))
    finally:
        if ask_yes_no(f'\nУдалить временный профиль {tmp}?',default=True):
            shutil.rmtree(tmp,ignore_errors=True)
            print('Временный профиль удалён.')
        else:
            print(f'Профиль сохранён: {tmp}')
    pause()


def service_menu():
    st=collect_status()
    if not st['service_unit']:
        clear_with_header('Управление фоновой службой')
        print('Сначала выберите роль («Главный сервер» или «Клиент»), запустив панель через пункт 1 или 2.')
        pause()
        return
    unit=st['service_unit']
    if not shutil.which('systemctl'):
        clear_with_header('Управление фоновой службой')
        print('Команда systemctl не найдена в этой системе.')
        pause()
        return
    while True:
        choice=choose_from_menu(SERVICE_ITEMS,collect_status,subtitle=f'Служба: {unit}')
        if choice in ('back','quit'):
            return
        clear_with_header(f'Служба {unit}')
        if choice=='svc-enable':
            if not (Path.home()/'.local/opt/orbit/current/start.sh').is_file():
                print('Сначала устанавливаем NodeHarbor в ~/.local/opt/orbit/current…')
                if run_command(['/bin/sh',str(ROOT/'deploy-server.sh'),'--install-only'])!=0:
                    pause()
                    continue
            USER_UNITS.mkdir(parents=True,exist_ok=True)
            src=ROOT/'packaging/systemd'/unit
            dst=USER_UNITS/unit
            shutil.copyfile(src,dst)
            print(f'Скопирован юнит: {dst}')
            if run_command(['systemctl','--user','daemon-reload'])==0:
                run_command(['systemctl','--user','enable','--now',unit])
            run_command(['systemctl','--user','--no-pager','status',unit])
        elif choice=='svc-start':
            run_command(['systemctl','--user','start',unit])
            run_command(['systemctl','--user','--no-pager','status',unit])
        elif choice=='svc-stop':
            run_command(['systemctl','--user','stop',unit])
            print('Служба остановлена.')
        elif choice=='svc-disable':
            run_command(['systemctl','--user','disable','--now',unit])
            print('Автозапуск отключён и служба остановлена.')
        elif choice=='svc-status':
            run_command(['systemctl','--user','--no-pager','status',unit])
            if shutil.which('journalctl'):
                print('\n--- Последние логи ---')
                run_command(['journalctl','--user','-u',unit,'-n','25','--no-pager'])
        pause()


def run_recover():
    st=collect_status()
    clear_with_header('Восстановление 2FA владельца')
    if st['role']!='server':
        print('Восстановление 2FA доступно только в роли «Главный сервер».')
        pause()
        return
    paused_unit,ok=maybe_pause_service(st)
    if not ok:
        pause()
        return
    try:
        run_command([sys.executable,'-B',str(ROOT/'app/orbit.py'),'--recover-2fa'])
    finally:
        if paused_unit and ask_yes_no(f'\nЗапустить фоновую службу {paused_unit} обратно?',default=True):
            run_command(['systemctl','--user','start',paused_unit])
    pause()


def main():
    if os.geteuid()==0:
        raise SystemExit('Запустите NodeHarbor от обычного пользователя Linux без sudo.')
    if len(sys.argv)==2 and sys.argv[1]=='--stop':
        stopped,remaining,units=stop_processes()
        if not stopped and not units and not remaining:
            print('Запущенных процессов NodeHarbor не найдено.')
            return 0
        if units:
            print('Остановлены службы:',', '.join(units))
        if stopped:
            print('Остановлены процессы (PID):',', '.join(map(str,stopped)))
        if remaining:
            print('Не удалось остановить (PID):',', '.join(map(str,remaining)))
            return 1
        return 0
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        os.execv(sys.executable,[sys.executable,'-B',str(ROOT/'app/supervisor.py')])
    while True:
        choice=choose_from_menu(MAIN_ITEMS,collect_status)
        if choice=='quit':
            return 0
        if choice=='start':
            run_supervisor([],'NodeHarbor · панель в браузере (Ctrl+C — остановка)')
        elif choice=='start-nobrowser':
            run_supervisor(['--no-browser'],'NodeHarbor · запуск без браузера (Ctrl+C — остановка)')
        elif choice=='headless':
            st=collect_status()
            if st['role']=='new':
                clear_with_header('Фоновый режим (headless)')
                print('Роль ещё не выбрана. Сначала запустите пункт 1 или 2 и выберите «Главный сервер» или «Клиент».')
                pause()
            else:
                run_supervisor(['--headless'],'NodeHarbor · фоновый режим (Ctrl+C — остановка)')
        elif choice=='stop-old':
            run_stop_old()
        elif choice=='doctor':
            clear_with_header('Самодиагностика компьютера')
            run_command([sys.executable,'-B',str(ROOT/'app/orbit.py'),'--doctor'])
            pause()
        elif choice=='sandbox':
            run_sandbox()
        elif choice=='install':
            run_install()
        elif choice=='service':
            service_menu()
        elif choice=='recover':
            run_recover()


if __name__=='__main__':
    sys.exit(main())
