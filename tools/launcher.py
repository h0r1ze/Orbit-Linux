#!/usr/bin/env python3
"""NodeHarbor Linux. Generated releases embed the trusted public key and version."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

VERSION='@VERSION@'
KEY='@PUBLIC_KEY@'
ARCHIVE='Orbit-Linux-Server.zip'
BASE='https://github.com/h0r1ze/Orbit-Linux/releases/download/v'+VERSION+'/'


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,url):
        parsed=urllib.parse.urlsplit(url)
        if parsed.scheme!='https' or parsed.hostname not in (
                'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'):
            raise ValueError('Неожиданный адрес загрузки.')
        return super().redirect_request(req,fp,code,msg,headers,url)


def install():
    if VERSION.startswith('@'):
        raise ValueError('Скачайте NodeHarbor.py из раздела Releases.')
    if not shutil.which('openssl'):
        raise ValueError('Для проверки подписи установите OpenSSL.')
    print('Первая установка NodeHarbor. Загружаем версию '+VERSION+'…',flush=True)
    with tempfile.TemporaryDirectory() as folder:
        tmp=Path(folder)
        (tmp/'release.pub').write_text(KEY)
        for name,limit in ((ARCHIVE+'.sig',8192),(ARCHIVE,32*1024*1024)):
            with urllib.request.build_opener(Redirect()).open(BASE+name,timeout=40) as response:
                data=response.read(limit+1)
            if not data or len(data)>limit:
                raise ValueError('Неверный размер загрузки.')
            (tmp/name).write_bytes(data)
        if subprocess.run(['openssl','dgst','-sha256','-verify','release.pub',
                           '-signature',ARCHIVE+'.sig',ARCHIVE],cwd=tmp,capture_output=True).returncode:
            raise ValueError('Не подтверждена подпись пакета. Установка остановлена.')
        with zipfile.ZipFile(tmp/ARCHIVE) as package:
            if package.read('Orbit/app/VERSION').decode().strip()!=VERSION:
                raise ValueError('Неверная версия пакета.')
            package.extractall(tmp)
        subprocess.run(['/bin/sh','deploy-server.sh','--install-only'],cwd=tmp/'Orbit',check=True)


def main():
    if os.getuid()==0 or sys.version_info<(3,9):
        raise SystemExit('Запустите от обычного пользователя без sudo. Нужен Python 3.9 или новее.')
    os.umask(0o077)
    current=Path.home()/'.local/opt/orbit/current'
    if (current/'start.sh').is_file() and not (current/'app/VERSION').is_file():
        raise SystemExit('Обнаружена версия 1.0.0. Сохраните копию данных и обновите главный сервер из полного архива.')
    if not (current/'start.sh').is_file():
        install()
    os.execl('/bin/sh','sh',str(current/'start.sh'))


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,subprocess.SubprocessError,zipfile.BadZipFile,KeyError) as exc:
        raise SystemExit('Не удалось запустить NodeHarbor. '+str(exc)+' Проверьте доступ к GitHub или используйте полный архив.')
