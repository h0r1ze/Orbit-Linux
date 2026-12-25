"""Read-only, self-contained Linux inventory. Also sent via stdin to Python on the host."""
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

BASE = 'hostname distro kernel arch model cpu cores ram disk free uptime'.split()
EXTRA = 'vendor bios available swap load usage interfaces drives ssh_from ssh_to ssh_port'.split()
VPN = 'version fw diag node firewallIp firstVirtualIp accessUdpPort visibility proxyType encryption accessIp accessPort forwardId numRealIps numTunnelingIps'.split()
TOOLS = '/usr/bin:/usr/sbin:/bin:/sbin:/opt/vipnet/bin:/opt/vipnetclient/bin'


def read(path):
    try:
        with open(path, encoding='utf8', errors='replace') as f:
            return f.read(65536).strip()
    except OSError:
        return ''


def field(path, key, sep=':'):
    for line in read(path).splitlines():
        name, _, value = line.partition(sep)
        if name.strip() == key:
            return value.strip().strip('"')
    return ''


def clean(value):
    return ''.join(c if c.isprintable() else ' ' for c in str(value))[:512]


def command(args, seconds=3):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=seconds, env=dict(os.environ,LC_ALL='C',PATH=TOOLS))
        out = p.stdout[:65536].decode('utf8','replace')
        msg = (p.stderr[:4096].decode('utf8','replace')+' '+out[:1024]).lower()
        if any(s in msg for s in ('not permitted','permission denied','access denied',
                                   'недостаточно прав','отказано в доступе','requires root')):
            return '', 'Нет прав'
        if p.returncode:
            return '', 'Ошибка клиента'
        return out, ''
    except subprocess.TimeoutExpired:
        return '', 'Нет ответа'
    except OSError:
        return '', 'Недоступно'


def address(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ''


def port(value):
    return value if re.fullmatch('[0-9]{1,5}',value) and 0<int(value)<65536 else ''


def node_data(text, requested):
    # The access-point subsection repeats "node"; it must never replace the target.
    split=re.split(r'(?im)^[ \t]*(Access point for node|The ip address table for node)[ \t]*:?[ \t]*',text,maxsplit=1)
    row, section, rest=split if len(split)==3 else (text,'','')
    def fields(block):
        return {k.lower():v.strip() for k,v in re.findall(r'(?m)^\s*([a-zA-Z0-9_]+)\s*:[ \t]*([^\r\n]+)',block)}
    raw=fields(row)
    if not raw.get('node'):
        return {'diag':'Неизвестный формат ответа'}
    if raw['node'].upper()!=requested.upper():
        return {'diag':'ID в ответе не совпадает'}
    data={'node':requested.upper()}
    for name in ('proxyType','visibility','encryption','forwardId','numRealIps','numTunnelingIps'):
        data[name]=clean(raw.get(name.lower(),''))[:64]
    for name in ('firewallIp','firstVirtualIp'):
        data[name]=address(raw.get(name.lower(),''))
    data['accessUdpPort']=port(raw.get('accessudpport',''))
    if section.lower()=='access point for node' and rest.strip().upper().startswith(requested.upper()):
        point=fields(rest.split('The ip address table')[0])
        data['accessIp']=address(point.get('ipaddress',''))
        data['accessPort']=port(point.get('udpport',''))
    data['diag']='Параметры получены' if data['firewallIp'] else 'Нет корректного firewallIp'
    return data


def firewall(text):
    for line in text.splitlines():
        match=re.fullmatch(r'\s*(?:firewall(?: status| state| mode)?|status|state|mode|режим|состояние)\s*[:=]\s*(.{1,80})',line,re.I)
        if match:
            return clean(match.group(1).strip())
    return 'Статус не распознан'


def vipnet(node=''):
    data=dict.fromkeys(VPN,'')
    exe=shutil.which('vipnetclient',path=TOOLS)
    if not exe:
        data.update(version='Не найден',fw='Нет данных',diag='Клиент не найден')
        return data
    text,error=command([exe,'--version'])
    match=re.search(r'\b\d+\.\d+(?:[.-]\d+)*',text)
    data['version']=match.group() if match else error or 'Версия не определена'
    text,error=command([exe,'fw','info'])
    data['fw']=error or firewall(text)
    if not node:
        data['diag']='Укажите ID узла'
        return data
    if not re.fullmatch('[0-9a-fA-F]{8}', node):
        raise ValueError('Некорректный ID узла')
    modes=['vpndiag','iplirdiag'] if match and int(match.group().split('.')[0])>=5 else ['iplirdiag','vpndiag']
    for mode in modes:
        text,error=command([exe,mode,'-s','ipsettings','--node-info',node.upper()])
        data['diag']=error or 'Неизвестный формат ответа'
        if error in ('Нет прав','Нет ответа'):
            break
        if not error:
            data.update(node_data(text,node))
            if data['diag']!='Неизвестный формат ответа':
                break
    return data


def network():
    exe=shutil.which('ip',path=TOOLS)
    if not exe:
        return ''
    text,_=command([exe,'-j','address','show'],2)
    result=[]
    try:
        for item in json.loads(text):
            if item.get('ifname')=='lo':
                continue
            ips=[a['local']+'/'+str(a['prefixlen']) for a in item.get('addr_info',[])
                 if a.get('scope')=='global' and address(a.get('local',''))]
            result.append(' '.join([item['ifname'],item.get('operstate',''),item.get('address','')]+ips))
    except (ValueError,TypeError,KeyError,AttributeError):
        return ''
    return ' · '.join(result)


def inventory(full=False,node=''):
    disk=shutil.disk_usage('/')
    def mem(name):
        parts=field('/proc/meminfo',name).split()
        return round(int(parts[0])/1048576,1) if parts and parts[0].isdigit() else ''
    data=dict(hostname=socket.gethostname(),distro=field('/etc/os-release','PRETTY_NAME','=') or 'Linux',
              kernel=platform.release(),arch=platform.machine(),model=read('/sys/class/dmi/id/product_name'),
              cpu=field('/proc/cpuinfo','model name') or platform.machine(),cores=os.cpu_count() or '?',
              ram=mem('MemTotal'),disk=round(disk.total/2**30,1),free=round(disk.free/2**30,1),
              uptime=int(float(read('/proc/uptime').split()[0])//3600),
              vendor=read('/sys/class/dmi/id/sys_vendor'),bios=read('/sys/class/dmi/id/bios_version'),
              available=mem('MemAvailable'),swap=mem('SwapTotal'),load=' / '.join(read('/proc/loadavg').split()[:3]),
              usage=round(100*disk.used/max(1,disk.total),1),interfaces=network() if full else '',
              drives='',ssh_from='',ssh_to='',ssh_port='')
    if os.path.isdir('/sys/block'):
        for name in sorted(os.listdir('/sys/block')):
            if not name.startswith(('sd','vd','nvme','mmcblk','xvd','hd')):
                continue
            base='/sys/block/'+name
            size=read(base+'/size')
            if size.isdigit():
                data['drives']+=('%s %s %.1f GiB  '%(name,read(base+'/device/model'),int(size)/2097152))
    connection=os.environ.get('SSH_CONNECTION','').split()
    if len(connection)==4 and sys.argv[0]=='-':
        data.update(ssh_from=address(connection[0]),ssh_to=address(connection[2]),ssh_port=port(connection[3]))
    data.update(vipnet(node) if full else dict.fromkeys(VPN,''))
    return {k:clean(v) for k,v in data.items()}


def write_card():
    import argparse
    import time
    from pathlib import Path
    parser=argparse.ArgumentParser(description='Сохранить локальную карточку ПК NodeHarbor без подключения к серверу.')
    parser.add_argument('--card',action='store_true')
    for key in ('org','place','sector','room','person','label','host','node','output'):
        parser.add_argument('--'+key)
    args=parser.parse_args()
    def ask(key,caption,limit,required=False,default=''):
        value=getattr(args,key)
        if value is None:
            value=input(caption+(' ['+default+']' if default else '')+' → ')
        value=value.strip() or default
        if (required and not value) or len(value)>limit or (value and not value.isprintable()):
            parser.error('Проверьте поле «'+caption+'». Максимум символов '+str(limit))
        return value
    print('NodeHarbor · Сбор на этом компьютере. Сведения останутся в файле. Для пропуска необязательных полей нажмите Enter.')
    host=ask('host','Уникальное имя или адрес ПК',253,True,socket.gethostname())
    if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',host) or re.match(r'^(localhost([.]|$)|127[.]|0[.])',host,re.I):
        parser.error('Нужно уникальное сетевое имя или адрес ПК вместо локального адреса.')
    item=dict(format='orbit-pc-2',host=host,org=ask('org','Организация',60,True),
              place=ask('place','Площадка или здание',60,True),sector=ask('sector','Сектор',60),
              room=ask('room','Кабинет',40),person=ask('person','ФИО сотрудника',160),
              label=ask('label','Описание рабочего места',80))
    node=ask('node','ID узла ViPNet для проверки, если известен',8)
    if node and not re.fullmatch('[a-fA-F0-9]{8}',node):
        parser.error('ID узла должен содержать 8 шестнадцатеричных символов.')
    item.update(info=inventory(True,node),collected=int(time.time()))
    path=Path(args.output or ('nodeharbor-'+host[:100]+'-'+time.strftime('%Y%m%d-%H%M%S')+'.json'))
    os.umask(0o077)
    try:
        with path.open('x',encoding='utf-8') as out:
            json.dump(item,out,ensure_ascii=False,indent=2)
    except OSError as exc:
        parser.error('Не удалось создать файл. Укажите другой путь через --output. '+str(exc))
    print('Готово. Передайте файл владельцу сервера по защищённому каналу.\n'+str(path.resolve()))


if __name__=='__main__':
    if sys.argv[0]!='-' and '--card' in sys.argv:
        write_card()
        sys.exit(0)
    print(json.dumps(inventory(len(sys.argv)>1,sys.argv[1] if len(sys.argv)>1 and sys.argv[1]!='full' else '')))
