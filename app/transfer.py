"""Owner-only, offline JSON transfers. Preview and commit use the same validation."""
import hashlib
import json
import re
import time

import collect
import viewers


def require(condition,message='Проверьте формат и версию файла NodeHarbor.'):
    if not condition:
        raise ValueError(message)


def export_admins(db):
    sites={str(s['id']):s for s in viewers.directory(db)}
    parts={s['id']:s['name'] for s in db.execute('SELECT id,name FROM sectors')}
    parts[0]=''
    hosts={r['id']:r['host'] for r in db.execute('SELECT id,host FROM pc')}
    result=[]
    for account in viewers.accounts(db):
        policy=account['scope']
        rules=policy['sites']
        branches=None
        if rules is not None:
            branches=[]
            for key,ids in rules.items():
                if key not in sites:
                    continue
                site=sites[key]
                names=None if ids is None else [parts[i] for i in ids if i in parts]
                if names!=[]:
                    branches.append(dict(org=site['org'],place=site['place'],sectors=names))
        ssh=policy['ssh'] if account['role']=='full' else []
        result.append(dict(login=account['login'],ips=account['ips'],role=account['role'],
                           sites=branches,ssh=None if ssh is None else [hosts[i] for i in ssh if i in hosts]))
    return dict(format='orbit-admins-1',accounts=result)


def import_admins(db,data,owner):
    users=data['accounts']
    require(type(users)==list and 0<len(users)<=1000,'Нужно от 1 до 1000 учётных записей.')
    sites={(s['org'],s['place']):str(s['id']) for s in viewers.directory(db)}
    units={(s['org'],s['name']):s['id'] for s in db.execute(
        'SELECT a.org,b.id,b.name FROM sectors b JOIN sites a ON a.id=b.anchor')}
    pcs={r['host'].lower():r for r in db.execute('SELECT id,host,site,sector FROM pc WHERE is_local=0')}
    taken={r['login'].casefold() for r in viewers.accounts(db)}|{owner.casefold()}
    changes=[]
    skipped=[]
    for item in users:
        require(type(item)==dict and set(item)=={'login','ips','role','sites','ssh'})
        login=item['login']
        require(type(login)==str and type(item['ips'])==list and all(type(x)==str for x in item['ips']))
        if login.casefold() in taken:
            skipped.append(login+' · логин уже есть')
            continue
        taken.add(login.casefold())
        rules=None
        if item['sites'] is not None:
            require(type(item['sites'])==list)
            rules={}
            for s in item['sites']:
                site=sites.get((s['org'],s['place']))
                if site is None:
                    skipped.append(login+' · площадка не найдена · '+s['org']+' / '+s['place'])
                    continue
                require(site not in rules)
                if s['sectors'] is None:
                    rules[site]=None
                else:
                    require(type(s['sectors'])==list)
                    ids=[]
                    for name in s['sectors']:
                        sid=0 if name=='' else units.get((s['org'],name))
                        if sid is None:
                            skipped.append(login+' · сектор не найден · '+name)
                        else:
                            ids.append(sid)
                    if ids:
                        rules[site]=ids
        scope=dict(sites=rules,ssh=None)
        if item['ssh'] is not None:
            require(type(item['ssh'])==list)
            scope['ssh']=[]
            for host in item['ssh']:
                pc=pcs.get(host.lower())
                if pc and viewers.visible(scope,pc):
                    scope['ssh'].append(pc['id'])
                else:
                    skipped.append(login+' · нет доступного ПК · '+host)
        viewers.manage(db,dict(mode='create',login=login,ips=','.join(item['ips']),
                               role=item['role'],scope=scope),owner,stage=True)
        rights='Только просмотр' if item['role']=='view' else 'Полный доступ · SSH '+(
            'для всех видимых' if scope['ssh'] is None else str(len(scope['ssh']))+' ПК')
        changes.append(' · '.join([login,rights,'все организации' if rules is None else 'площадок '+str(len(rules)),', '.join(item['ips'])]))
    return changes,skipped


def clean_name(value,optional=False):
    require(type(value)==str and len(value)<=60 and '·' not in value and value.isprintable()
            and (optional or value.strip()),'Проверьте названия организации, площадки и сектора.')
    return ' '.join(value.split())


def import_pc(db,item,save):
    info=item['info']
    require(type(info)==dict and set(info)==set(collect.BASE+collect.EXTRA+collect.VPN)
            and all(type(v)==str and len(v)<=512 and v.isprintable() for v in info.values()),
            'Неполный отчёт. Повторите сбор актуальным скриптом.')
    t=item['collected']
    require(type(t)==int and 0<t<=time.time()+300,'Проверьте дату сбора и часы компьютера.')
    host=item['host']
    require(type(host)==str and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}',host)
            and not re.match(r'^(localhost([.]|$)|127[.]|0[.])',host,re.I),'Укажите уникальный адрес ПК.')
    org=clean_name(item['org'])
    place=clean_name(item['place'])
    unit=clean_name(item['sector'],True)
    require(org.casefold()!='без организации' and unit.casefold()!='без сектора','Укажите реальные названия подразделений.')
    for field in ('person','room','label'):
        require(type(item[field])==str)
    changes=[]
    current=db.execute('SELECT * FROM pc WHERE host=?',(host,)).fetchone()
    if current:
        require(not current['is_local'] and current['file_only'],'Адрес занят управляемым ПК. Импорт поверх него запрещён.')
        require(current['success']<t,'Карточка уже содержит такой же или более свежий отчёт.')
    sites=viewers.directory(db)
    selected=next((s for s in sites if s['org'].casefold()==org.casefold() and s['place'].casefold()==place.casefold()),None)
    if selected:
        site=selected['id']
        org=selected['org']
    else:
        site=max(s['id'] for s in sites)+1
        org=next((s['org'] for s in sites if s['org'].casefold()==org.casefold()),org)
        db.execute('INSERT INTO sites VALUES(?,?,?,?)',(site,org,place,'SITE-'+str(site)))
        changes.append('Создать площадку · '+org+' / '+place)
    sector=0
    if unit:
        sector=next((s['id'] for s in db.execute('SELECT x.id,x.name FROM sectors x JOIN sites s ON x.anchor=s.id WHERE s.org=?',(org,))
                     if s['name'].casefold()==unit.casefold()),None)
        if sector is None:
            sector=db.execute('INSERT INTO sectors(anchor,name) VALUES(?,?)',(site,unit)).lastrowid
            changes.append('Создать сектор · '+unit)
    row=dict(host=host,site=site,sector=sector,person=item['person'],room=item['room'],label=item['label'])
    if current:
        row['id']=current['id']
        changes.append('Обновить карточку и заменить ФИО, кабинет и сведения · '+host)
    else:
        changes.append('Создать карточку · '+host)
    save(db,row,bool(current))
    for k in ('ssh_from','ssh_to','ssh_port'):
        info[k]=''
    payload=json.dumps(info,ensure_ascii=False)
    vpn=json.dumps({k:info[k] for k in collect.VPN})
    db.execute("""UPDATE pc SET info=?,checked=?,success=?,error='',delivery='file',file_only=1,
                  vpn_info=?,vpn_at=?,received=?,elapsed=0 WHERE host=?""",(payload,t,t,vpn,t,len(payload.encode()),host))
    changes.extend([' / '.join([org,place,unit or 'Без сектора']),
                    (item['person'] or 'Без ФИО')+' · кабинет '+(item['room'] or 'не указан'),
                    item['label'] or 'Без описания',info['hostname']+' · '+info['distro']+' · '+info['arch'],
                    info['cpu']+' · ОЗУ '+info['ram']+' ГиБ · диск '+info['disk']+' ГиБ',
                    'Сбор · '+time.strftime('%d.%m.%Y %H:%M',time.localtime(t))])
    return changes,[]


def staff(db):
    return [dict(row) for row in db.execute("""SELECT p.host,p.person,p.room,s.org,s.place,
            coalesce(u.name,'') AS sector FROM pc p JOIN sites s ON p.site=s.id
            LEFT JOIN sectors u ON p.sector=u.id ORDER BY p.id""")]


def import_staff(db,data):
    people=data['people']
    require(type(people)==list and people,'Файл не содержит сотрудников.')
    known={p['host'].lower():p for p in staff(db)}
    used=set()
    changes=[]
    skipped=[]
    for person in people:
        require(type(person)==dict and set(person)=={'host','person','room','org','place','sector'})
        require(all(type(x)==str and x.isprintable() for x in person.values()))
        host=person['host'].lower()
        require(host not in used and len(host)<=253,'Повтор или ошибка в адресе ПК.')
        used.add(host)
        pc=known.get(host)
        if not pc or any(person[k]!=pc[k] for k in ('org','place','sector')):
            skipped.append(host+' · нет такого ПК в указанном подразделении')
            continue
        name=' '.join(person['person'].split())
        room=person['room'].strip()
        require(len(name)<=160 and len(room)<=40,'ФИО до 160 знаков, кабинет до 40.')
        name=name or pc['person']
        room=room or pc['room']
        if (pc['person'],pc['room'])==(name,room):
            skipped.append(host+' · без изменений')
            continue
        changes.append(host+' · '+(pc['person'] or '—')+' / '+(pc['room'] or '—')+' → '+(name or '—')+' / '+(room or '—'))
        db.execute('UPDATE pc SET person=?,room=? WHERE host=?',(name,room,host))
    return changes,skipped


def process(db,d,owner,save):
    with viewers.guard:
        db.execute('BEGIN IMMEDIATE')
        if d['op']=='export-staff':
            people=[p for p in staff(db) if p['person'] or p['room']]
            viewers.audit(db,'Экспорт сотрудников · '+str(len(people)))
            return dict(format='orbit-staff-1',people=people)
        if d['op']=='export-users':
            result=export_admins(db)
            viewers.audit(db,'Экспорт администраторов · '+str(len(result['accounts'])))
            return result
        data=d.get('data')
        require(type(data)==dict)
        kind=data.get('format')
        try:
            if kind=='orbit-admins-1':
                changes,skipped=import_admins(db,data,owner)
            elif kind=='orbit-staff-1':
                changes,skipped=import_staff(db,data)
            elif kind=='orbit-pc-2':
                changes,skipped=import_pc(db,data,save)
            else:
                raise ValueError('Откройте JSON с администраторами или отчёт collect.py --card.')
        except (KeyError,AttributeError,TypeError,OverflowError,IndexError):
            raise ValueError('Не удалось прочитать поля файла. Повторите экспорт.')
        digest=hashlib.sha256(json.dumps([data,changes,skipped],sort_keys=True).encode()).hexdigest()
        if 'confirm' not in d:
            db.rollback()
            return dict(changes=changes,skipped=skipped,preview=digest)
        require(changes and d['confirm']==digest,'Данные изменились. Повторите проверку файла.')
        if kind=='orbit-pc-2':
            viewers.audit(db,'Отчёт из файла · '+data['host'])
        else:
            viewers.audit(db,('Импорт сотрудников · ' if kind=='orbit-staff-1' else 'Импорт администраторов · ')+str(len(changes)))
        return dict(done=True)
