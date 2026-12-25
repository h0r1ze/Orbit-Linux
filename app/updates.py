"""Signed Orbit releases. The server alone contacts GitHub. No remote commands."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

ROOT=Path(__file__).resolve().parent
VERSION=(ROOT/'VERSION').read_text().strip()
BASE=Path.home()/'.local/opt/orbit'
CACHE=BASE/'updates'
DATA=Path.home()/'.local/share/orbit-linux'
REPO='h0r1ze/Orbit-Linux'
API='https://api.github.com/repos/'+REPO+'/releases/latest'
ZIP='Orbit-Linux-Server.zip'
SIG=ZIP+'.sig'
LIMIT=32*1024*1024
CHECK_INTERVAL=21600
guard=threading.Lock()
state=dict(current=VERSION,latest='',checked=0,busy=False,message='',issue='')
restart=threading.Event()
client_status='idle'
shutdown=None
blocked=lambda:False


def version(value):
    if not isinstance(value,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}',value):
        raise ValueError('Некорректная версия релиза.')
    return tuple(map(int,value.split('.')))


def write(path,value):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    temp=path.with_name('.'+path.name+'-'+secrets.token_hex(6))
    try:
        with temp.open('x',encoding='utf8') as f:
            json.dump(value,f,ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)


def read(path):
    try:
        data=json.loads(path.read_text())
        return data if isinstance(data,dict) else {}
    except (OSError,ValueError):
        return {}


def active():
    target=read(CACHE/'rollout.json').get('version')
    return target if target==VERSION else ''


def publish(target):
    write(CACHE/'rollout.json',dict(version=target,at=int(time.time())))


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,url):
        parsed=urllib.parse.urlsplit(url)
        if parsed.scheme!='https' or parsed.hostname not in (
                'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'):
            raise ValueError('Неожиданный адрес загрузки.')
        return super().redirect_request(req,fp,code,msg,headers,url)


def github(url,limit):
    req=urllib.request.Request(url,headers={'User-Agent':'Orbit-Linux/'+VERSION})
    with urllib.request.build_opener(Redirect()).open(req,timeout=25) as response:
        payload=response.read(limit+1)
        if len(payload)>limit:
            raise ValueError('Слишком большой файл обновления.')
        return payload


def latest():
    release=json.loads(github(API,1024*1024))
    tag=release['tag_name']
    if not tag.startswith('v') or release['draft'] or release['prerelease']:
        raise ValueError('Нужен стабильный релиз.')
    target=tag[1:]
    version(target)
    assets={a['name'] for a in release['assets']}
    if version(target)>version(VERSION) and not {ZIP,SIG}<=assets:
        raise ValueError('В релизе отсутствует подписанный комплект.')
    return target


def verify(folder):
    if not shutil.which('openssl'):
        raise ValueError('Для проверки подписи нужен OpenSSL.')
    result=subprocess.run(['openssl','dgst','-sha256','-verify',str(ROOT/'release.pub'),
        '-signature',str(folder/SIG),str(folder/ZIP)],capture_output=True,timeout=20)
    if result.returncode:
        raise ValueError('Подпись пакета не подтверждена. Установка отменена.')


def unpack(folder,target,output):
    version(target)
    verify(folder)
    total=0
    paths=set()
    with zipfile.ZipFile(folder/ZIP) as archive:
        if len(archive.infolist())>1500:
            raise ValueError('Слишком много файлов.')
        for entry in archive.infolist():
            parts=entry.filename.rstrip('/').split('/')
            if parts[0]!='Orbit' or any(p in ('','.','..') or '\\' in p for p in parts):
                raise ValueError('Недопустимый путь в архиве.')
            mode=entry.external_attr>>16
            if stat.S_ISLNK(mode):
                raise ValueError('Ссылки в архиве запрещены.')
            if entry.is_dir():
                continue
            total+=entry.file_size
            if total>96*1024*1024 or len(parts)<2:
                raise ValueError('Неверный размер архива.')
            name='/'.join(parts[1:])
            path=output/name
            path.parent.mkdir(parents=True,exist_ok=True)
            with archive.open(entry) as src,path.open('xb') as dst:
                shutil.copyfileobj(src,dst)
            path.chmod(0o700 if mode&0o111 else 0o600)
            paths.add(name)
    if (output/'app/VERSION').read_text().strip()!=target:
        raise ValueError('Версия пакета не совпадает с релизом.')
    manifest='packaging/files.sha256'
    remaining=paths-{manifest}
    for line in (output/manifest).read_text().splitlines():
        digest,name=line.split('  ',1)
        if name not in remaining or hashlib.sha256((output/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('Контрольная сумма файла не совпадает.')
        remaining.remove(name)
    if remaining or not {'app/orbit.py','app/supervisor.py','start.sh'}<=paths:
        raise ValueError('Неполный комплект обновления.')


def fetch(target,download):
    version(target)
    if version(target)<version(VERSION):
        raise ValueError('Установка старой версии запрещена.')
    CACHE.mkdir(parents=True,exist_ok=True)
    final=CACHE/target
    if final.exists():
        try:
            verify(final)
            return
        except (ValueError,OSError):
            os.replace(final,CACHE/('rejected-'+secrets.token_hex(6)))
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        tmp=Path(tmp)
        package=tmp/'download'
        package.mkdir()
        for name,limit in [(SIG,8192),(ZIP,LIMIT)]:
            data=download(name,limit)
            if not data or len(data)>limit:
                raise ValueError('Неверный размер загрузки.')
            (package/name).write_bytes(data)
        unpack(package,target,tmp/'test')
        os.replace(package,final)


def schedule(target,role):
    if blocked() or not shutdown or 'ORBIT_SUPERVISED' not in os.environ:
        raise ValueError('Завершите терминалы и исправления. Для обновлений запускайте NodeHarbor через start.sh.')
    if os.geteuid()==0:
        raise ValueError('Запускайте NodeHarbor без прав root.')
    write(CACHE/'pending.json',dict(version=target,role=role))
    state['message']='Перезапуск NodeHarbor. Войдите в новой вкладке.'
    restart.set()
    threading.Timer(1.5,shutdown).start()


def server_task(apply,expected):
    try:
        target=latest()
        state.update(latest=target,checked=int(time.time()),issue='',message='Проверка завершена')
        if not apply:
            return
        if expected!=target:
            raise ValueError('Релиз изменился. Проверьте версию и подтвердите ещё раз.')
        state['message']='Загрузка и проверка подписи'
        prefix='https://github.com/'+REPO+'/releases/download/v'+target+'/'
        fetch(target,lambda name,limit:github(prefix+name,limit))
        if target==VERSION:
            publish(target)
            state['message']='Пакет готов. Клиенты получат его при следующем отчёте.'
        else:
            schedule(target,'server')
    except Exception as exc:
        reason=str(exc) if type(exc)==ValueError else 'Не удалось получить или проверить пакет. Проверьте доступ к GitHub и место на диске.'
        state.update(issue=reason,message='')
    finally:
        with guard:
            state['busy']=restart.is_set()


def begin(apply=False,expected=''):
    with guard:
        if state['busy']:
            raise ValueError('Проверка или установка уже выполняется.')
        if apply and (not expected or expected!=state['latest'] or blocked()):
            raise ValueError('Обновите сведения о релизе и завершите активные SSH-сеансы и исправления.')
        state.update(busy=True,issue='',message='Проверяем GitHub…')
        threading.Thread(target=server_task,args=(apply,expected),daemon=True).start()


def monitor(stop):
    while not stop.is_set():
        try:
            begin()
        except ValueError:
            pass
        if stop.wait(CHECK_INTERVAL):
            break


def backup_info():
    parent=BASE/'backups'
    if not parent.is_dir():
        return dict(count=0,bytes=0)
    dirs=[p for p in parent.iterdir() if p.is_dir() and not p.is_symlink()]
    total=0
    for d in dirs:
        for f in d.rglob('*'):
            try:
                if f.is_file() and not f.is_symlink():
                    total+=f.stat().st_size
            except OSError:
                pass
    return dict(count=len(dirs),bytes=total)


def status(db):
    rows=[dict(r) for r in db.execute("""SELECT a.pc,p.host,p.label,a.reported,a.app_version,a.update_state
            FROM agents a JOIN pc p ON p.id=a.pc WHERE a.credential IS NOT NULL ORDER BY p.host""")]
    return dict(**state,clients=rows,rollout=active(),last=read(CACHE/'result.json'),blocked=blocked(),backups=backup_info())


def serve(handler):
    # This endpoint serves only the signed release already approved by the owner.
    target=active()
    name=handler.path.split('/')[-1]
    if not target or name not in (ZIP,SIG) or handler.path!='/updates/'+target+'/'+name:
        return handler.send_error(404)
    auth=handler.headers.get('Authorization','')
    pc=handler.headers.get('Orbit-PC','')
    if not re.fullmatch('[1-9][0-9]{0,17}',pc) or not re.fullmatch('Bearer [a-zA-Z0-9_-]{43}',auth):
        return handler.send_error(403)
    with handler.server.database() as db:
        row=db.execute('SELECT credential FROM agents WHERE pc=?',(int(pc),)).fetchone()
    if not row or not row[0] or not secrets.compare_digest(row[0],hashlib.sha256(auth[7:].encode()).hexdigest()):
        return handler.send_error(403)
    file=CACHE/target/name
    if not file.is_file():
        return handler.send_error(503)
    with file.open('rb') as f:
        handler.send_response(200)
        handler.send_header('Content-Type','application/octet-stream')
        handler.send_header('Content-Length',str(os.fstat(f.fileno()).st_size))
        handler.end_headers()
        shutil.copyfileobj(f,handler.wfile)


def client(target,download):
    global client_status
    if not target or restart.is_set():
        return
    try:
        if version(target)<=version(VERSION):
            client_status='current'
            return
        last=read(CACHE/'result.json')
        if last.get('failed')==target:
            client_status='rollback'
            return
        if blocked():
            client_status='busy'
            return
        client_status='download'
        fetch(target,download)
        schedule(target,'client')
    except Exception:
        client_status='failed'
