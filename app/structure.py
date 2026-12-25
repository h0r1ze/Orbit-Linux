"""Organization, site, sector, and regrouping operations on the inventory DB."""
import hashlib
import json

import viewers


def directory(db):
    return viewers.directory(db)


def structure_name(val):
    if type(val)!=str or not val.isprintable() or not 1<=len(val.strip())<=60 or '·' in val:
        raise ValueError('Укажите название от 1 до 60 символов без разделителя «·».')
    return ' '.join(val.split())


def change_directory(db,d,log):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    selected=next((s for s in sites if s['id']==d.get('id')),None)
    mode=d.get('mode')
    if mode!='create' and not selected:
        raise ValueError('Обновите список площадок.')
    if selected and selected['org']=='Без организации' and mode!='create':
        raise ValueError('Это служебная группа.')
    if mode in ('create','rename'):
        org=structure_name(d.get('org'))
        if org.casefold()=='без организации':
            raise ValueError('Название зарезервировано.')
        if any(s['org'].casefold()==org.casefold() and (mode=='create' or s['org']!=selected['org']) for s in sites):
            raise ValueError('Организация уже есть. Можно добавить к ней площадку.')
    else:
        org=selected['org']
    if mode=='rename':
        db.execute('UPDATE sites SET org=? WHERE org=?',(org,selected['org']))
        log(db,'Организация · '+selected['org']+' → '+org)
        return
    place=structure_name(d.get('place'))
    if any(s['org']==org and s['place'].casefold()==place.casefold() and (mode!='edit' or s!=selected) for s in sites):
        raise ValueError('Такая площадка уже есть у этой организации.')
    if mode=='edit':
        db.execute('UPDATE sites SET place=? WHERE id=?',(place,selected['id']))
        log(db,org+' · Площадка · '+selected['place']+' → '+place)
    elif mode in ('create','add'):
        idx=max((s['id'] for s in sites),default=-1)+1
        db.execute('INSERT INTO sites VALUES(?,?,?,?)',(idx,org,place,'SITE-'+str(idx)))
        log(db,'Добавлено · '+org+' · '+place)
    else:
        raise ValueError('Неизвестная операция.')


def sectors(db):
    # The anchor is a stable site ID. Renaming or merging an organization
    # updates its sector membership through the join, regardless of PC location.
    return [dict(s) for s in db.execute("""SELECT x.id,x.name,s.org FROM sectors x
            JOIN sites s ON s.id=x.anchor ORDER BY x.id""")]


def change_sector(db,d,pcs_fn,log):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    items=sectors(db)
    if topology(sites,pcs_fn(db),items)!=d.get('revision'):
        raise ValueError('Структура изменилась. Откройте дерево заново.')
    site=next((s for s in sites if s['id']==d.get('site')),None)
    if not site or site['org']=='Без организации':
        raise ValueError('Выберите организацию.')
    org=site['org']
    current=next((x for x in items if x['id']==d.get('id') and x['org']==org),None)
    mode=d.get('mode')
    if mode!='create' and not current:
        raise ValueError('Сектор не найден.')
    if mode=='delete':
        if db.execute('SELECT 1 FROM pc WHERE sector=?',(current['id'],)).fetchone():
            raise ValueError('Сначала переведите все ПК в другой сектор или выберите «Без сектора».')
        db.execute('DELETE FROM sectors WHERE id=?',(current['id'],))
        log(db,org+' · Удалён пустой сектор · '+current['name'])
        return
    name=structure_name(d.get('name'))
    if name.casefold()=='без сектора' or any(x['org']==org and x['name'].casefold()==name.casefold()
            and (mode=='create' or x!=current) for x in items):
        raise ValueError('Это название занято. Выберите другое.')
    if mode=='create':
        db.execute('INSERT INTO sectors(anchor,name) VALUES(?,?)',(site['id'],name))
        log(db,org+' · Новый сектор · '+name)
    elif mode=='rename':
        db.execute('UPDATE sectors SET name=? WHERE id=?',(name,current['id']))
        log(db,org+' · Сектор · '+current['name']+' → '+name)
    else:
        raise ValueError('Неизвестная операция.')


def topology(sites,rows,items):
    data=[sites,items,[[r[k] for k in ('id','site','host','label','person','sector','pinned','room')] for r in rows]]
    return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()


def regroup(db,d,log):
    db.execute('BEGIN IMMEDIATE')
    sites=directory(db)
    by_id={s['id']:s for s in sites}
    rows=db.execute('SELECT id,site,host,label,person,sector,pinned,room FROM pc ORDER BY id').fetchall()
    items=sectors(db)
    if topology(sites,rows,items)!=d.get('revision'):
        raise ValueError('Состав реестра изменился. Вернитесь к дереву и проверьте выбор.')
    mode=d.get('mode')
    ids=d.get('ids')
    if not isinstance(ids,list) or not ids or any(type(i)!=int for i in ids) or len(set(ids))!=len(ids):
        raise ValueError('Проверьте выбор.')
    ids=set(ids)
    dest=d.get('dest')
    target=next((s for s in sites if s['id']==dest and type(dest)==int),None)
    apply=d.get('apply') is True
    changes=[]
    if mode!='merge' and any(r['id'] in ids and r['pinned'] for r in rows):
        raise ValueError('Сначала снимите замок с выбранных ПК.')
    if mode=='assign':
        selected=[r for r in rows if r['id'] in ids]
        if len(selected)!=len(ids) or type(dest)!=int:
            raise ValueError('Проверьте выбор ПК и сектора.')
        item=next((s for s in items if s['id']==dest),None)
        if dest and (not item or any(by_id[r['site']]['org']!=item['org'] for r in selected)):
            raise ValueError('Сектор должен принадлежать организации всех выбранных ПК.')
        affected=[r for r in selected if r['sector']!=dest]
        if not affected:
            raise ValueError('Все выбранные ПК уже распределены так.')
        title='Сектор · '+(item['name'] if item else 'Без сектора')
        if apply:
            db.executemany('UPDATE pc SET sector=? WHERE id=?',[(dest,r['id']) for r in affected])
            for r in affected:
                log(db,r['host']+' · '+by_id[r['site']]['org']+' · '+title)
        return dict(title=title,changes=[],ids=[r['id'] for r in affected])
    if mode=='merge':
        if not target or not ids.issubset({s['id'] for s in sites}):
            raise ValueError('Выберите организации.')
        org=target['org']
        sources={s['org'] for s in sites if s['id'] in ids}
        if org in sources or 'Без организации' in sources or org=='Без организации':
            raise ValueError('Выберите разные организации.')
        if any(r['pinned'] and by_id[r['site']]['org'] in sources for r in rows):
            raise ValueError('В присоединяемой организации есть закреплённые ПК. Сначала снимите замки.')
        dest_rank=min(s['pos'] for s in sites if s['org']==org)
        sector_names={x['name'].casefold() for x in items if x['org']==org}
        for x in items:
            if x['org'] not in sources:
                continue
            name=x['name']
            n=1
            while name.casefold() in sector_names:
                n+=1
                suffix=' ('+str(n)+')'
                name=x['name'][:60-len(suffix)].rstrip()+suffix
            sector_names.add(name.casefold())
            changes.append('Сектор · '+x['org']+' · '+x['name']+' → '+org+' · '+name)
            if apply and name!=x['name']:
                db.execute('UPDATE sectors SET name=? WHERE id=?',(name,x['id']))
        taken={s['place'].casefold() for s in sites if s['org']==org}
        moved=set()
        for s in sites:
            if s['org'] not in sources:
                continue
            place=s['place']
            n=1
            while place.casefold() in taken:
                n+=1
                suffix=' ('+str(n)+')'
                place=s['place'][:60-len(suffix)].rstrip()+suffix
            taken.add(place.casefold())
            moved.add(s['id'])
            changes.append(s['org']+' · '+s['place']+' → '+org+' · '+place)
            if apply:
                db.execute('INSERT OR REPLACE INTO site_rank VALUES(?,?)',(s['id'],dest_rank))
                db.execute('UPDATE sites SET org=?,place=? WHERE id=?',(org,place,s['id']))
        affected=[r for r in rows if r['site'] in moved]
        title='Объединить в «'+org+'»'
    elif mode in ('move','split','detach'):
        affected=[r for r in rows if r['id'] in ids]
        if len(affected)!=len(ids):
            raise ValueError('Компьютер не найден.')
        if mode=='split':
            org=structure_name(d.get('org'))
            place=structure_name(d.get('place'))
            if org.casefold()=='без организации' or any(s['org'].casefold()==org.casefold() for s in sites):
                raise ValueError('Название занято. Выберите другую организацию или переместите ПК в существующую.')
            target=None
        elif mode=='detach':
            org,place='Без организации','Не распределены'
            target=next((s for s in sites if s['org']==org),None)
        elif not target:
            raise ValueError('Выберите площадку.')
        if not target:
            idx=max((s['id'] for s in sites),default=-1)+1
            if apply:
                db.execute('INSERT INTO sites VALUES(?,?,?,?)',(idx,org,place,'SITE-'+str(idx)))
        else:
            idx,org,place=target['id'],target['org'],target['place']
        affected=[r for r in affected if r['site']!=idx]
        if not affected:
            raise ValueError('Все выбранные компьютеры уже находятся здесь.')
        title=('Создать и перенести в ' if mode=='split' else 'Перенести в ')+org+' · '+place
        reset=[r for r in affected if r['sector'] and by_id[r['site']]['org']!=org]
        if reset:
            changes.append('При смене организации перейдут в «Без сектора» · '+str(len(reset))+' ПК')
        if apply:
            db.executemany('UPDATE pc SET site=?,sector=? WHERE id=?',
                [(idx,r['sector'] if by_id[r['site']]['org']==org else 0,r['id']) for r in affected])
    else:
        raise ValueError('Неизвестная операция.')
    if apply:
        log(db,title+' · ПК '+str(len(affected)))
        for change in changes:
            log(db,change)
        for r in affected:
            log(db,r['host']+' · '+by_id[r['site']]['org']+' · '+by_id[r['site']]['place']+' → '+org+('' if mode=='merge' else ' · '+place))
    return dict(title=title,changes=changes,ids=[r['id'] for r in affected])
