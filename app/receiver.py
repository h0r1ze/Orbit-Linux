"""Inventory reports and IP-restricted administrator sessions."""
import datetime
import http.client
import http.server
import ipaddress
import json
import re
import secrets
import ssl
import subprocess
import threading
import time

import access, enrollment, viewers, ssh_fix
import collect, updates

FIELDS=set(collect.BASE+collect.EXTRA+collect.VPN)
listener=None
listen_error=''
sender_lock=threading.Lock()
retry=threading.Event()
last_result='Подготовка первого отчёта'
last_ok=0
on_ssh_event=None


def endpoint(host,port):
    ip=ipaddress.IPv4Address(str(host))
    if ip.is_unspecified or ip.is_multicast or int(ip)==4294967295 or type(port)!=int or not 1024<=port<=65535:
        raise ValueError('Укажите конкретный IPv4 и порт от 1024 до 65535.')
    return str(ip),port


def fingerprint(cert):
    import hashlib
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest().upper()


def local_ipv4s():
    import shutil
    exe=shutil.which('ip',path='/usr/sbin:/sbin:/usr/bin:/bin')
    if not exe:
        return []
    try:
        out=subprocess.run([exe,'-j','-4','address','show'],
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=4,
            env={'LC_ALL':'C','PATH':'/usr/sbin:/sbin:/usr/bin:/bin'}).stdout
        items=json.loads(out)
    except (OSError,subprocess.SubprocessError,ValueError):
        return []
    seen=set()
    result=[]
    for item in items:
        iface=str(item.get('ifname',''))
        if not iface or iface=='lo':
            continue
        state=str(item.get('operstate',''))
        for addr in item.get('addr_info',[]):
            raw=addr.get('local','')
            try:
                ip,_=endpoint(raw,8443)
            except ValueError:
                continue
            if ip in seen:
                continue
            seen.add(ip)
            result.append(dict(iface=iface,ip=ip,state=state))
    result.sort(key=lambda x:(0 if x['state'].upper()=='UP' else 1,x['iface'],x['ip']))
    return result


def cert_ips(folder):
    cert=folder/'receiver.crt'
    if not cert.is_file():
        return []
    try:
        out=subprocess.run(['/usr/bin/openssl','x509','-ext','subjectAltName','-noout','-in',str(cert)],
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=5,
            env={'LC_ALL':'C','PATH':'/usr/bin:/bin'}).stdout
    except (OSError,subprocess.SubprocessError):
        return []
    seen=[]
    for raw in re.findall(r'IP Address:([0-9.]+)',out):
        try:
            ip=str(ipaddress.IPv4Address(raw))
        except ValueError:
            continue
        if ip not in seen:
            seen.append(ip)
    return seen


def make_certificate(folder,host,extra_ips=None):
    host,_=endpoint(host,8443)
    key,cert=folder/'receiver.key',folder/'receiver.crt'
    if key.exists() or cert.exists():
        if not (key.is_file() and cert.is_file()):
            raise ValueError('Неполная пара ключей HTTPS. Восстановите сертификат и ключ из копии.')
        return
    ips=[host]
    for raw in (extra_ips or []):
        try:
            ip,_=endpoint(raw,8443)
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    san=','.join('IP:'+ip for ip in ips)
    try:
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:3072','-nodes',
            '-keyout',str(key),'-out',str(cert),'-days','365','-subj','/CN=NodeHarbor Inventory',
            '-addext','subjectAltName='+san,'-addext','basicConstraints=critical,CA:FALSE',
            '-addext','extendedKeyUsage=serverAuth'],stdin=subprocess.DEVNULL,
            capture_output=True,check=True,timeout=60)
        key.chmod(0o600)
    except (OSError,subprocess.SubprocessError):
        key.unlink(missing_ok=True)
        cert.unlink(missing_ok=True)
        raise ValueError('Нужен OpenSSL с поддержкой req -addext. Проверьте права на каталог.')


def cert_expiry(folder):
    cert=folder/'receiver.crt'
    if not cert.is_file():
        return 0
    try:
        out=subprocess.run(['/usr/bin/openssl','x509','-enddate','-noout','-in',str(cert)],
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=5,
            env={'LC_ALL':'C','PATH':'/usr/bin:/bin'}).stdout.strip()
        if not out.startswith('notAfter='):
            return 0
        dt=datetime.datetime.strptime(out[9:].strip(),'%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except (OSError,subprocess.SubprocessError,ValueError):
        return 0


def renew_certificate(folder,host,extra_ips=None):
    host,_=endpoint(host,8443)
    key,cert=folder/'receiver.key',folder/'receiver.crt'
    stamp=f'{int(time.time())}-{secrets.token_hex(3)}'
    key_bak=folder/('receiver.key.bak-'+stamp)
    cert_bak=folder/('receiver.crt.bak-'+stamp)
    moved=[]
    try:
        for src,dst in ((key,key_bak),(cert,cert_bak)):
            if src.exists():
                src.replace(dst)
                moved.append((src,dst))
        make_certificate(folder,host,extra_ips)
        if key_bak.is_file():
            key_bak.chmod(0o600)
    except Exception:
        for src,dst in moved:
            if dst.exists():
                dst.replace(src)
        raise ValueError('Не удалось перевыпустить сертификат HTTPS. Прежний сертификат сохранён.')


def invite(db,folder,pc,admin=''):
    if not listener:
        raise ValueError('Сначала включите приём отчётов.')
    if pc['is_local']:
        raise ValueError('Выберите удалённый ПК.')
    key=secrets.token_urlsafe(32)
    until=int(time.time())+900
    if db.execute('SELECT 1 FROM agents WHERE pc=? AND credential IS NOT NULL',(pc['id'],)).fetchone():
        raise ValueError('Сначала отзовите предыдущую привязку.')
    db.execute('INSERT OR REPLACE INTO agents(pc,invite,until,adminpub) VALUES(?,?,?,?)',(pc['id'],access.digest(key),until,admin))
    return dict(format='orbit-invite-1',host=listener.server_address[0],port=listener.server_address[1],
                certificate=(folder/'receiver.crt').read_text(),ticket=key,expires=until,
                pc=pc['id'],name=pc['host'],ssh=enrollment.fingerprint(admin) if admin else '')


def parse_card(card):
    if type(card)!=dict or card.get('format')!='orbit-invite-1':
        raise ValueError('Выберите файл приглашения NodeHarbor.')
    host,port=endpoint(card.get('host'),card.get('port'))
    cert=card.get('certificate')
    if (type(cert)!=str or len(cert)>8192 or cert.count('BEGIN CERTIFICATE')!=1
        or not re.fullmatch('[a-zA-Z0-9_-]{43}',str(card.get('ticket','')))
        or type(card.get('pc'))!=int or not 0<card['pc']<2**63 or type(card.get('expires'))!=int
        or type(card.get('name'))!=str or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',card['name'])):
        raise ValueError('Файл приглашения повреждён.')
    if card['expires']<=time.time():
        raise ValueError('Срок приглашения истёк. Запросите новое.')
    fingerprint(cert)
    return dict(host=host,port=port,certificate=cert,pc=card['pc'],name=card['name'],
                ticket=card['ticket'],credential=secrets.token_urlsafe(32))


def receive(db,pc,token,ticket,info,request=None,peer=''):
    if type(info)!=dict or set(info)!=FIELDS or any(
        type(x)!=str or len(x)>512 or (x and not x.isprintable()) for x in info.values()):
        return False
    if not re.fullmatch('[a-zA-Z0-9_-]{43}',token):
        return False
    try:
        ip_obj=ipaddress.IPv4Address(peer) if peer else None
        peer_ip=str(ip_obj) if ip_obj else ''
        usable_peer=bool(ip_obj and not ip_obj.is_loopback and not ip_obj.is_unspecified
                         and not ip_obj.is_multicast and int(ip_obj)!=4294967295)
    except ValueError:
        peer_ip=''
        usable_peer=False
    now=int(time.time())
    db.execute('BEGIN IMMEDIATE')
    row=db.execute('SELECT a.*,p.vpn_source,p.vpn_id,p.host,p.label,p.link,p.pinned FROM agents a JOIN pc p ON p.id=a.pc WHERE a.pc=? AND p.is_local=0',(pc,)).fetchone()
    if not row:
        return False
    hashed=access.digest(token)
    if row['credential']:
        if request:
            return False
        if not secrets.compare_digest(row['credential'],hashed):
            return False
    elif (ticket and row['invite'] and now<row['until'] and
          secrets.compare_digest(row['invite'],access.digest(ticket))):
        if request:
            if not row['adminpub'] or request['fp']!=enrollment.fingerprint(row['adminpub']):
                return False
            user=enrollment.username(request['user'])
            node=enrollment.public(request['node'])
            db.execute('UPDATE pc SET file_only=0 WHERE id=?',(pc,))
            db.execute('UPDATE agents SET sshuser=?,node=? WHERE pc=?',(user,node,pc))
            db.execute('INSERT INTO log(at,event) VALUES(?,?)',(now,row['host']+' · SSH запрошен · '+user+' · '+enrollment.fingerprint(node)))
            request['confirmed']=row['adminpub']
        db.execute('UPDATE agents SET credential=?,invite=NULL,until=0 WHERE pc=?',(hashed,pc))
        db.execute('INSERT INTO log(at,event) VALUES(?,?)',(now,row['host']+' · Клиент привязан по HTTPS'))
    else:
        return False
    for field in ('ssh_from','ssh_to','ssh_port'):
        info[field]=''
    payload=json.dumps(info)
    db.execute("UPDATE agents SET reported=?,peer_ip=CASE WHEN ?!='' THEN ? ELSE peer_ip END WHERE pc=?",
               (now,peer_ip,peer_ip,pc))
    db.execute("""UPDATE pc SET success=?,checked=?,info=?,error='',received=?,elapsed=0,
                  delivery='https',seen=max(seen,?) WHERE id=?""",(now,now,payload,len(payload),now,pc))
    if (usable_peer and peer_ip!=row['host'] and not row['pinned']
            and (row['host'].startswith('pending-') or row['link']!='up')
            and not db.execute('SELECT 1 FROM pc WHERE host=? COLLATE NOCASE AND id!=?',(peer_ip,pc)).fetchone()):
        new_label=row['label'] or ('' if row['host'].startswith('pending-') else row['host'][:80])
        db.execute("UPDATE pc SET host=?,label=?,link='',probed=0,ssh_hint='' WHERE id=?",(peer_ip,new_label,pc))
        db.execute('INSERT INTO log(at,event) VALUES(?,?)',
                   (now,row['host']+' → '+peer_ip+' · Адрес SSH определён автоматически по подключению клиента'))
    if row['vpn_source']=='pc' and not row['vpn_id']:
        vpn={k:info[k] for k in collect.VPN}
        db.execute('UPDATE pc SET vpn_info=?,vpn_at=? WHERE id=?',(json.dumps(vpn),now,pc))
    return True


class Reports(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_GET(self):
        if self.path.startswith('/updates/'):
            return updates.serve(self)
        viewers.dispatch(self)
    def do_POST(self):
        if self.path=='/view/api':
            return viewers.dispatch(self)
        job=''
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=65536 or self.headers.get('Transfer-Encoding'):
                raise ValueError()
            raw=self.rfile.read(n)
            if self.path!='/report' or self.headers.get('Content-Type')!='application/json':
                raise ValueError()
            pc=int(self.headers['Orbit-PC'])
            if not 0<pc<2**63:
                raise ValueError()
            token=self.headers.get('Authorization','')
            if not token.startswith('Bearer '):
                raise ValueError()
            request=None
            if 'Orbit-SSH' in self.headers:
                request=dict(fp=self.headers['Orbit-SSH'],user=self.headers.get('Orbit-User',''),node=self.headers.get('Orbit-Node',''))
            info=json.loads(raw)
            woke=[]
            with self.server.database() as db:
                before=db.execute('SELECT host FROM pc WHERE id=?',(pc,)).fetchone()
                accepted=receive(db,pc,token[7:],self.headers.get('Orbit-Invite',''),info,request,peer=self.client_address[0])
                if accepted:
                    after=db.execute('SELECT host FROM pc WHERE id=?',(pc,)).fetchone()
                    if before and after and before['host']!=after['host']:
                        woke.append(1)
                    job=ssh_fix.exchange(db,pc,self.headers,on_complete=lambda:woke.append(1))
                    ver=self.headers.get('Orbit-Version','')
                    phase=self.headers.get('Orbit-State','')
                    if not re.fullmatch(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}',ver):
                        ver=''
                    if phase not in ('idle','current','failed','rollback','busy','download'):
                        phase=''
                    if ver:
                        if db.execute("UPDATE agents SET queue_phase='',queue_note='',queue_id='' WHERE pc=? AND queue_phase!=''",(pc,)).rowcount:
                            db.execute("INSERT INTO log(at,event) SELECT ?,host||' · Клиент сообщил версию '||? FROM pc WHERE id=?",(int(time.time()),ver,pc))
                    db.execute('UPDATE agents SET app_version=?,update_state=? WHERE pc=?',(ver,phase,pc))
            if woke and on_ssh_event:
                on_ssh_event()
            status=204 if accepted else 403
        except (ValueError,TypeError,KeyError,RecursionError):
            status=400
        except Exception:
            status=503
        self.send_response(status)
        if status==204 and job:
            self.send_header('NodeHarbor-Restrict-Modes',job)
        if status==204 and updates.active():
            self.send_header('Orbit-Update',updates.active())
        if status==204 and request:
            self.send_header('Orbit-Key',request['confirmed'])
        self.send_header('Content-Length','0')
        self.end_headers()


class TLSReceiver(http.server.ThreadingHTTPServer):
    request_queue_size=64
    slots=threading.BoundedSemaphore(24)
    def process_request(self,request,addr):
        if not self.slots.acquire(False):
            request.close()
            return
        try:
            super().process_request(request,addr)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self,request,addr):
        try:
            request.settimeout(10)
            with self.ctx.wrap_socket(request,server_side=True) as conn:
                self.finish_request(conn,addr)
        except OSError:
            pass
        finally:
            request.close()
            self.slots.release()


def start(folder,database,host,port):
    global listener,listen_error
    host,port=endpoint(host,port)
    if listener:
        raise ValueError('Приёмник уже работает.')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(folder/'receiver.crt',folder/'receiver.key')
    srv=TLSReceiver((host,port),Reports)
    srv.views=viewers.assets()
    srv.ctx=ctx
    srv.database=database
    listener=srv
    listen_error=''
    threading.Thread(target=srv.serve_forever,daemon=True).start()


def stop():
    global listener,listen_error
    if listener:
        listener.shutdown()
        listener.server_close()
        listener=None
        viewers.clear()
    listen_error=''


def connection(config):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=config['certificate'])
    conn=http.client.HTTPSConnection(config['host'],config['port'],context=ctx,timeout=12)
    try:
        conn.connect()
        if conn.sock.getpeercert(binary_form=True)!=ssl.PEM_cert_to_DER_cert(config['certificate']):
            raise ssl.SSLError('Certificate mismatch')
        return conn
    except Exception:
        conn.close()
        raise


def download(config,target,name,limit):
    conn=connection(config)
    try:
        conn.request('GET','/updates/'+target+'/'+name,headers={
            'Orbit-PC':str(config['pc']),'Authorization':'Bearer '+config['credential']})
        response=conn.getresponse()
        if response.status!=200:
            raise ValueError('Пакет недоступен.')
        return response.read(limit+1)
    finally:
        conn.close()


def post(config,report,request=None,offer=None):
    conn=connection(config)
    try:
        headers={'Orbit-Version':updates.VERSION,'Orbit-State':updates.client_status,
                 'Authorization':'Bearer '+config['credential'],'Content-Type':'application/json',
                 'Orbit-PC':str(config['pc'])}
        if offer is not None:
            headers['NodeHarbor-Check']=ssh_fix.client(config)
            headers['NodeHarbor-Diag']=ssh_fix.diagnostics()
            if config.get('ssh_ack'):
                headers['NodeHarbor-Ack']=config['ssh_ack']
                headers['NodeHarbor-Result']=config['ssh_outcome']
        if config.get('ticket'):
            headers['Orbit-Invite']=config['ticket']
        if request:
            headers.update({'Orbit-SSH':request['admin'],'Orbit-User':request['user'],'Orbit-Node':request['node']})
        conn.request('POST','/report',body=json.dumps(report).encode(),headers=headers)
        response=conn.getresponse()
        if request and response.status==204:
            key=enrollment.public(response.getheader('Orbit-Key',''))
            if enrollment.fingerprint(key)!=request['admin']:
                raise ValueError('Ключ SSH не совпадает с подтверждённым отпечатком.')
            request['key']=key
        if offer is not None and response.status==204:
            offer['job']=response.getheader('NodeHarbor-Restrict-Modes','')
            offer['version']=response.getheader('Orbit-Update','')
        return response.status
    finally:
        conn.close()


def send_once(database):
    global last_result,last_ok
    with sender_lock:
        with database() as db:
            role,cfg=access.settings(db)
        if role!='client':
            return False
        try:
            last_result='Собираем и отправляем отчёт…'
            offer={}
            status=post(cfg,collect.inventory(True),offer=offer)
            if status==204:
                last_ok=int(time.time())
                last_result='Отчёт принят сервером'
                cfg.pop('ticket',None)
                cfg['last']=last_ok
                if not offer.get('job'):
                    cfg.pop('ssh_ack',None)
                    cfg.pop('ssh_outcome',None)
                acknowledge=ssh_fix.process(cfg,offer.get('job',''))
                with database() as db:
                    access.store(db,cfg)
                if acknowledge:
                    retry.set()
                target=offer.get('version')
                if target:
                    updates.client(target,lambda name,limit:download(cfg,target,name,limit))
                return True
            last_result='Сервер отклонил отчёт. Проверьте привязку и срок приглашения.' if status==403 else 'Ответ сервера: '+str(status)
        except ssl.SSLError:
            last_result='Не подтверждён сертификат сервера. Проверьте адрес и время.'
        except (OSError,ValueError,http.client.HTTPException):
            last_result='Не удалось передать отчёт. Проверьте сеть, ViPNet и адрес сервера.'
        return False


def sender(database,stopping):
    while not stopping.is_set():
        retry.clear()
        if send_once(database):
            delay=300
        else:
            delay=60
        retry.wait(delay)
