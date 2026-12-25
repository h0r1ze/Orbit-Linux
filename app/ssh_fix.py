"""One fixed maintenance action for an existing, consented SSH grant."""
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

import access
import enrollment

DIAG_NOTES={
    'home_modes':'Домашняя папка ~ доступна на запись группе или другим пользователям — OpenSSH (StrictModes) может отклонять вход. Проверьте права ~ вручную (chmod go-w ~).',
    'sshd_off':'На ПК не активна служба OpenSSH (sshd). Включите sshd на ПК или через «Этот компьютер → Исправить всё».',
    'sshd_missing':'На ПК не установлен сервер OpenSSH (/usr/sbin/sshd). Установите его на ПК или через «Этот компьютер → Исправить всё».',
}

CHECKS={
    'ok':'Клиент проверил разрешённый ключ и права файлов. Нарушений нет.',
    'modes':'На ПК обнаружены лишние права доступа к файлам SSH.',
    'removed':'Нет действующей записи ключа. Для возврата доступа нужна новая привязка с согласием на ПК.',
    'changed':'Пользователь или ключ ПК изменился. Сверьте данные перед повторной привязкой.',
    'unsafe':'Не удалось безопасно проверить файлы SSH. Проверьте владельца, ссылки и права вручную.',
    'fixed':'Клиент ограничил права файлов SSH. Дождитесь повторной проверки входа.',
}


def initialize(db):
    fields={r['name'] for r in db.execute('PRAGMA table_info(agents)')}
    for name in ('ssh_check','ssh_job','ssh_result','ssh_diag'):
        if name not in fields:
            db.execute(f"ALTER TABLE agents ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
    if 'ssh_until' not in fields:
        db.execute('ALTER TABLE agents ADD COLUMN ssh_until INTEGER NOT NULL DEFAULT 0')


def diagnostics():
    issues=[]
    try:
        if Path.home().stat().st_mode & 0o022:
            issues.append('home_modes')
    except OSError:
        pass
    if not os.access('/usr/sbin/sshd',os.X_OK):
        issues.append('sshd_missing')
    elif Path('/run/systemd/system').is_dir() and os.access('/usr/bin/systemctl',os.X_OK):
        active=False
        for name in ('sshd.service','ssh.service','ssh.socket','sshd.socket'):
            try:
                if subprocess.run(['/usr/bin/systemctl','is-active','--quiet',name],
                                  stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL,timeout=1.5).returncode==0:
                    active=True
                    break
            except (OSError,subprocess.TimeoutExpired):
                active=True
                break
        if not active:
            issues.append('sshd_off')
    return ','.join(issues)


def owned(fd,directory=False):
    st=os.fstat(fd)
    valid=stat.S_ISDIR(st.st_mode) if directory else (
        stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=4194304)
    if not valid or st.st_uid!=os.getuid():
        raise ValueError('Проверьте владельца и тип файла SSH.')
    return stat.S_IMODE(st.st_mode)


def client(cfg,apply=False):
    grant=cfg.get('grant')
    if not grant:
        return 'removed'
    try:
        user,key=enrollment.local()
        if user!=grant['user'] or enrollment.fingerprint(key)!=grant['node']:
            return 'changed'
        line=grant['line']
        prefix='from="'+cfg['host']+'",restrict,pty '
        if not line.startswith(prefix) or enrollment.fingerprint(line[len(prefix):])!=grant['admin']:
            return 'changed'
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
        directory=os.open(Path.home()/'.ssh',flags|os.O_DIRECTORY)
        try:
            mode=owned(directory,True)
            with os.fdopen(os.open('authorized_keys',flags,dir_fd=directory),'rb') as f:
                rights=owned(f.fileno())
                data=f.read(4194305)
                if len(data)>4194304 or data.splitlines().count(line.encode('ascii'))!=1:
                    return 'removed'
                if not (mode&0o022 or rights&0o022):
                    return 'ok'
                if not apply:
                    return 'modes'
                # Never add privileges, recreate a key or edit file content.
                if mode&0o022:
                    os.fchmod(directory,mode&0o700)
                if rights&0o022:
                    os.fchmod(f.fileno(),rights&0o600)
                return 'fixed'
        finally:
            os.close(directory)
    except FileNotFoundError:
        return 'removed'
    except (OSError,ValueError,KeyError,TypeError):
        return 'unsafe'


def panel(folder,row,apply=False):
    try:
        if enrollment.public(access.keyinfo(folder))!=enrollment.public(row['adminpub']):
            return 'changed'
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
        with os.fdopen(os.open(folder/'panel_ed25519',flags),'rb') as f:
            mode=owned(f.fileno())
            if mode&0o077:
                if apply:
                    os.fchmod(f.fileno(),mode&0o600)
                return 'modes'
            return 'ok'
    except (OSError,ValueError,TypeError):
        return 'changed'


def plan(db,folder,pc):
    row=db.execute("""SELECT a.* FROM agents a JOIN pc p ON p.id=a.pc
        WHERE a.pc=? AND p.host=? AND p.file_only=0 AND p.is_local=0 AND a.credential IS NOT NULL
        AND a.node IS NOT NULL AND a.adminpub IS NOT NULL AND a.sshuser IS NOT NULL""",
        (pc['id'],pc['host'])).fetchone()
    if not row:
        return None,dict(note='Для исправления нужен клиент с согласованным при привязке SSH.')
    local=panel(folder,row)
    if local=='changed':
        return row,dict(note='Проверьте ключ панели и его владельца. Автоматическая замена ключа отключена.')
    if local=='modes':
        return row,dict(fix='panel',note='Закрыть другим пользователям доступ к файлу ключа панели и проверить вход заново.')
    if row['ssh_job'] and row['ssh_until']>time.time():
        return row,dict(note='Ждём отчёта клиента по HTTPS. Заявка действует 30 минут.')
    if row['ssh_check']=='modes':
        return row,dict(fix='client',note='Ограничить права на ~/.ssh и authorized_keys при следующем отчёте ПК. Содержимое ключей не изменится.')
    diag=[DIAG_NOTES[k] for k in (row['ssh_diag'] or '').split(',') if k in DIAG_NOTES]
    if diag and row['ssh_check'] in ('','ok'):
        return row,dict(note=' '.join(diag))
    return row,dict(note=CHECKS.get(row['ssh_check'],'Обновите клиент до 1.1.3 или новее и дождитесь отчёта по HTTPS.'))


def request(db,folder,pc,kind,log):
    db.execute('BEGIN IMMEDIATE')
    row,step=plan(db,folder,pc)
    if kind not in ('panel','client') or step.get('fix')!=kind:
        raise ValueError('Условия изменились. Проверьте SSH ещё раз.')
    if kind=='panel':
        if panel(folder,row,True)!='modes':
            raise ValueError('Состояние ключа изменилось. Повторите проверку.')
        log(db,pc['host']+' · Ограничены права на файл ключа панели')
        return
    db.execute("""UPDATE agents SET ssh_job=?,ssh_until=?,ssh_result='' WHERE pc=?""",
        (secrets.token_hex(16),int(time.time())+1800,pc['id']))
    log(db,pc['host']+' · Запрошена проверка и ограничение прав SSH через HTTPS')


def exchange(db,pc,headers,on_complete=None):
    row=db.execute('SELECT ssh_job,ssh_until,node,sshuser,adminpub FROM agents WHERE pc=?',(pc,)).fetchone()
    if not row or not row['node'] or not row['sshuser'] or not row['adminpub']:
        return ''
    check=headers.get('NodeHarbor-Check','')
    diag=','.join(k for k in headers.get('NodeHarbor-Diag','').split(',') if k in DIAG_NOTES)
    job=row['ssh_job']
    db.execute('UPDATE agents SET ssh_check=?,ssh_diag=? WHERE pc=?',(check if check in CHECKS else '',diag,pc))
    if not job:
        return ''
    result=headers.get('NodeHarbor-Result','')
    failed=False
    if row['ssh_until']<=time.time():
        note='Срок заявки истёк. Повторите проверку SSH.'
        failed=True
    elif headers.get('NodeHarbor-Ack')==job and result in CHECKS:
        note=CHECKS[result]
        failed=result in ('changed','unsafe','removed')
    elif check in ('changed','unsafe','removed'):
        note=CHECKS[check]
        failed=True
    else:
        return job if check in CHECKS else ''
    db.execute("UPDATE agents SET ssh_job='',ssh_result=? WHERE pc=?",(note,pc))
    db.execute("UPDATE pc SET probed=0 WHERE id=?",(pc,))
    db.execute("INSERT INTO log(at,event) SELECT ?,host||' · '||? FROM pc WHERE id=?",
               (int(time.time()),note,pc))
    if failed:
        host_row=db.execute('SELECT host FROM pc WHERE id=?',(pc,)).fetchone()
        if host_row:
            detail=f"check={check} result={result} diag={diag}"
            db.execute('INSERT INTO errors(at,kind,source,host,summary,detail) VALUES(?,?,?,?,?,?)',
                       (int(time.time()),'ssh','ssh-fix',host_row[0],note[:300],detail[:1500]))
            db.execute('DELETE FROM errors WHERE id <= (SELECT coalesce(max(id),0)-500 FROM errors)')
    if on_complete:
        on_complete()
    return ''


def process(cfg,job):
    if not re.fullmatch('[a-f0-9]{32}',job) or not cfg.get('grant'):
        return False
    if cfg.get('ssh_ack')!=job:
        cfg['ssh_outcome']=client(cfg,True)
        cfg['ssh_ack']=job
        return True
    return False
