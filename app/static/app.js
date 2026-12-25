'use strict';
const $=id=>document.getElementById(id), modal=$('modal');
const delegated=location.pathname==='/console';
let unlocked=false,panelSession=sessionStorage.getItem(delegated?'orbitDelegate':'orbitSession')||'';
if(delegated){
 sessionStorage.removeItem('orbitDelegate');
 document.body.classList.add('delegated');
 document.querySelector('footer span').textContent='Полный доступ';
}
const token=location.hash.slice(1)||sessionStorage.keyOrbit;
if(!delegated&&location.hash){sessionStorage.keyOrbit=token; history.replaceState(null,'','/')}
let groups=[],sites=[],orgs=[],restricted=false;
const siteFor=id=>sites.find(s=>s.id===id);
const blockedSSH=r=>!!r.file_only||(delegated&&r.allowSSH!==true);
const sshAttr=r=>blockedSSH(r)?' disabled title="Нет разрешения SSH для этого ПК"':'';
function checkSelection(btn,items){
 const denied=items.some(blockedSSH);
 if(denied)btn.disabled=true;
 btn.title=denied?'Снимите отметки с ПК без разрешения SSH':''
}
function defaultSite(){return view>=0?view:sites.find(s=>s.org===orgs[-view-3])?.id??0}
const paths=['M3 3h18v13H3z M12 16v5m-5 0h10','M3 12a9 9 0 1 0 3-7L3 8m0-5v5h5m4-1v6l4 2','M5 21V3h14v18M9 7h1m4 0h1m-6 4h1m4 0h1m-6 4h1m4 0h1M3 21h18','M4 5l7 7-7 7m9 0h7','M4 10a8 8 0 0 1 14-4l2 3m0-5v5h-5M20 14a8 8 0 0 1-14 4l-2-3m0 5v-5h5'];
const icon=n=>'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[n]+'"/></svg>';
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const date=t=>t?new Date(t*1000).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}):'—';
let visible=[],chosen=new Set();
let net='',connected=true;
const links={local:'Локально',agent:'Клиент HTTPS',up:'В сети',down:'Нет связи',error:'Ошибка SSH',unknown:'Неизвестно'};
const DIAG_TEXT={
 home_modes:'Домашняя папка ~ доступна на запись группе или другим пользователям — OpenSSH (StrictModes) может отклонять вход. Проверьте права ~ вручную (chmod go-w ~).',
 sshd_off:'На ПК не активна служба OpenSSH (sshd). Включите sshd на ПК или через «Этот компьютер → Исправить всё».',
 sshd_missing:'На ПК не установлен сервер OpenSSH (/usr/sbin/sshd). Установите его на ПК или через «Этот компьютер → Исправить всё».'
};
const logFilter={q:'',kind:''};
let logTab='events',errorRows=[],errorCount=0,errorsLoaded=false,errorsDirty=false,errorKindFilter='';
const ERR_KIND_LABEL={ssh:'SSH',collect:'Сбор',system:'Система'};
function needsHelp(r){
 return !r.is_local&&!r.file_only&&(sshLink(r)==='error'||sshLink(r)==='down'||!!r.error||(r.paired&&!httpsFresh(r))||(!!r.ssh_pending&&r.ssh_until<Date.now()/1000)||!!r.ssh_diag)
}
function logCategory(text){
 const s=text.toLowerCase();
 if(/исправлен|прав|ограничен|ssh_fix|запрошена проверка|срок заявки/.test(s))return 'fix';
 if(/обновл|релиз|версию|очеред/.test(s))return 'update';
 if(/вход|выход|доступ|приглашен|парол|2fa|администратор|отозван|сертификат/.test(s))return 'auth';
 if(/ssh|связ|терминал|ключ|порт|имя пк/.test(s))return 'ssh';
 return 'sync'
}
function sshOutcome(r,output,result){
 if(!output.isConnected)return;
 output.replaceChildren(document.createTextNode(result.detail));
 output.dataset.id=r.id;
 output.classList.toggle('up',!!result.ok);
 output.classList.toggle('error',!result.ok&&!result.pending);
 if(result.pending){output.dataset.pending='1';return}
 delete output.dataset.pending;
 if(result.note){
  const note=document.createElement('span');note.className='fixNote';note.textContent=result.note;
  output.append(note)
 }
 if(!result.fix||delegated)return;
 const btn=document.createElement('button');btn.className='primary';btn.id='fixSSH';btn.textContent='Исправить';
 output.append(btn);
 btn.onclick=async()=>{
  if(!confirm((result.fix==='panel'?'Главный сервер':r.host)+' · '+result.note))return;
  btn.disabled=true;
  try{
   const next=await api('fix-ssh',{id:r.id,host:r.host,kind:result.fix});
   sshOutcome(r,output,next);await load()
  }catch(e){sshOutcome(r,output,{detail:e.message})}
 }
}
function reportedIPs(r){
 const out=[],seen=new Set();
 const add=raw=>{
  const s=String(raw||'').trim();
  if(!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s))return;
  const parts=s.split('.').map(Number);
  if(parts.some(n=>n<0||n>255)||parts[0]===127||parts[0]===0||parts[0]>=224)return;
  if(!seen.has(s)){seen.add(s);out.push(s)}
 };
 add(r.peer_ip);
 try{
  const ifaces=JSON.parse(r.info||'{}').interfaces||'';
  for(const m of ifaces.matchAll(/(?:^|\s)(\d{1,3}(?:\.\d{1,3}){3})(?:\/\d+)?(?=\s|$)/g))add(m[1]);
 }catch{}
 return out
}
async function rebindWithSSH(r,btn){
 if(!confirm('Отозвать текущую привязку «только отчёты» для '+r.host+' и создать новое приглашение с SSH?\n\nНа рабочем ПК нажмите «Заменить приглашение», загрузите файл и отметьте обе галочки.'))return;
 btn.disabled=true;
 try{
  await api('revoke',{id:r.id});
  const card=await api('invite',{id:r.id,ssh:true});
  saveFile('nodeharbor-'+r.host+'.json',card);
  await load();
  notify('Новое приглашение с SSH создано до '+date(card.expires)+' · загрузите его на ПК через «Заменить приглашение».');
  if(modal.open)detail(r.id)
 }catch(e){
  if($('err'))$('err').textContent=e.message;else notify(e.message)
 }finally{if(btn.isConnected)btn.disabled=false}
}
function connectionHelp(r){
 const local=!!r.is_local,allowed=!blockedSSH(r)&&!local;
 const why=local?'Это сам главный сервер. Для работы на нём откройте локальный терминал Linux.':
  r.file_only?'Карточка импортирована из файла. Владелец может разрешить сетевой опрос в карточке ПК.':
  !allowed?'Для этой учётной записи нет права на SSH. Обратитесь к владельцу панели.':
  r.ssh_hint||(r.link==='up'?'Последняя проверка SSH прошла успешно.':'Проверка SSH ещё не завершена.');
 const pairing=r.paired?(r.nodeFP?'Ключ подтверждён при привязке.':'Клиент отправляет отчёты по HTTPS, но ключ SSH не согласован. Для терминала нужна перепривязка с разрешением SSH.'):'ПК добавлен в список без привязки. Для управления нужен настроенный вход по SSH.';
 const st=sshLink(r),hf=httpsFresh(r);
 const ch='<div class="chRow">'+
  (r.paired?'<span class="badge '+(hf?'up':'error')+'">HTTPS · '+(hf?'✓ ':'✕ ')+esc(relTime(r.reported))+'</span>':'<span class="badge unknown">HTTPS · нет привязки</span>')+
  '<span class="badge '+st+'">SSH · '+esc(links[st])+'</span></div>';
 const diag=(r.ssh_diag||'').split(',').map(k=>DIAG_TEXT[k]).filter(Boolean);
 const tip=!delegated&&!local&&!r.pinned?reportedIPs(r).find(ip=>ip!==r.host):'';
 const showIPFix=!!tip&&(String(r.ssh_hint||'').startsWith('Имя ПК')||st==='error'||st==='down');
 const needRebind=!delegated&&!local&&r.paired&&!r.nodeFP;
 const fromHint=r.paired&&r.nodeFP&&String(r.ssh_hint||'').startsWith('Вход отклонён')?'Ключ на клиенте ограничен адресом сервера из приглашения (from="..."). При смене IP сервера или прохождении через NAT перепривяжите клиент с новым приглашением.':'';
 show('Связь с '+(r.label||r.host),'<p>'+esc(r.host)+' · '+esc(last(r))+'</p>'+ch+
  '<p id="sshReason" role="status">'+esc(why)+'</p>'+
  (fromHint?'<div class="warn diagWarn"><p>'+esc(fromHint)+'</p></div>':'')+
  (showIPFix?'<div class="ipHints"><span>В отчёте клиента указан IP <b>'+esc(tip)+'</b></span><button type="button" class="ipHint" id="useClientIP">Использовать IP '+esc(tip)+'</button></div>':'')+
  (diag.length?'<div class="warn diagWarn">'+diag.map(d=>'<p>'+esc(d)+'</p>').join('')+'</div>':'')+
  (needRebind?'<div class="warn diagWarn"><p>'+esc(pairing)+'</p>'+(server.receiving?'<button type="button" id="rebindSSH">Перепривязать с SSH</button>':'<p>Включите приём HTTPS в «Сервер и доступ», чтобы создать приглашение.</p>')+'</div>':(allowed&&!delegated?'<p>'+esc(pairing)+'</p>':''))+
  (allowed&&!delegated?'<button id="probeNow">Проверить SSH</button> ':'')+
  (allowed?'<button class="primary" id="connectNow">Открыть терминал</button> ':'')+
  (!delegated?'<button id="goCard">Карточка ПК</button>':''));
 if($('useClientIP'))$('useClientIP').onclick=async e=>{
  if(!confirm('Заменить SSH-адрес '+r.host+' на '+tip+' и сразу проверить SSH?'))return;
  const btn=e.currentTarget;btn.disabled=true;
  try{
   await api('edit',{revision,id:r.id,host:tip,site:r.site,sector:r.sector,label:r.label,person:r.person,room:r.room});
   await load();
   const updated=rows.find(x=>x.id===r.id);
   if(updated){
    connectionHelp(updated);
    if($('probeNow'))$('probeNow').click()
   }
  }catch(err){if($('err'))$('err').textContent=err.message;btn.disabled=false}
 };
 if($('rebindSSH'))$('rebindSSH').onclick=e=>rebindWithSSH(r,e.currentTarget);
 if(allowed&&!delegated&&r.ssh_pending){
  sshOutcome(r,$('sshReason'),r.ssh_until>Date.now()/1000?{pending:true,detail:'Ждём выполнения заявки по HTTPS.'}:{detail:'Срок заявки истёк. Проверьте связь по HTTPS и повторите проверку.'})
 }else if(allowed&&!delegated&&r.ssh_result){
  const note=document.createElement('span');note.className='fixNote';note.textContent=r.ssh_result;
  $('sshReason').append(note)
 }
 if($('goCard'))$('goCard').onclick=()=>detail(r.id);
 if(allowed)$('connectNow').onclick=()=>openDesk([r]);
 if($('probeNow'))$('probeNow').onclick=async e=>{
  const btn=e.currentTarget,output=$('sshReason');
  btn.disabled=true;delete output.dataset.pending;output.classList.remove('up','error');output.textContent='Проверяем вход…';
  try{
   const result=await api('probe-now',{id:r.id});
   sshOutcome(r,output,result);await load()
  }catch(err){sshOutcome(r,output,{detail:err.message})}finally{btn.disabled=false}
 }
}
function link(r){
 const transport=sshLink(r);
 if(connected&&r.paired&&r.reported&&Date.now()/1000-r.reported<360&&transport!=='up')return 'agent';
 return transport
}
function sshLink(r){
 if(r.is_local&&connected)return 'local';
 const age=Date.now()/1000-r.probed;
 return connected&&age>=-5&&age<150&&r.link?r.link:'unknown'
}
function last(r){if(r.is_local)return 'Этот ПК';return r.seen?relTime(r.seen):'Нет данных'}
let rows=[],events=[],view=-1,timer,busy=false;
function notify(s){$('toast').textContent=s;$('toast').hidden=false;clearTimeout(timer);timer=setTimeout(()=>$('toast').hidden=true,6500)}
async function api(op,args={}){
 if(delegated){
  const payload=['logout','touch'].includes(op)?{op}:{op:'panel',request:{op,...args}};
  const res=await fetch('/view/api',{method:'POST',headers:{Authorization:'Bearer '+panelSession,'Content-Type':'application/json'},body:JSON.stringify(payload),keepalive:op==='logout'});
  if(res.status===403){if(unlocked){unlocked=false;panelSession='';location.replace('/view')}throw Error('Войдите заново')}
  const out=await res.json();
  if(!res.ok||out.error)throw Error(out.error||'Запрос отклонён');
  return out
 }
 const res=await fetch('/api',{method:'POST',headers:{'X-Orbit-Session':panelSession,Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({op,...args})});
 if(!res.ok)throw Error('Откройте консоль заново через start.sh');
 const out=await res.json();if(out.locked&&unlocked){unlocked=false;sessionStorage.removeItem('orbitSession');location.reload()}if(out.error)throw Error(out.error);return out
}
const restartMessage='Запущена прежняя версия сервера NodeHarbor. Завершите её через Ctrl+C в терминале, запустите sh start.sh и войдите в новой вкладке.';
let revision='',outdated=false;
async function load(){try{
 const data=await api('state');
 outdated=!Array.isArray(data.sites)||!data.revision||!Array.isArray(data.sectors);
 if(outdated){
  if(!$('updateNotice')){
   const warning=document.createElement('p');warning.id='updateNotice';warning.role='alert';
   warning.textContent=restartMessage;document.querySelector('main').prepend(warning)
  }
  return
 }

 const oldOrg=orgs[-view-3];
 const prevErrorCount=errorCount;
 ({rows,events,server,sites,revision,sectors}=data);
 errorCount=data.errorCount||0;
 if(errorCount!==prevErrorCount)errorsDirty=true;
 restricted=!!data.restricted;
 document.body.classList.toggle('restricted',restricted);
 groups=[];for(const s of sites)groups[s.id]=s.org+' · '+s.place;
 if(view>=0&&!siteFor(view))view=-1;
 orgs=[...new Set([...sites].sort((a,b)=>a.pos-b.pos).map(s=>s.org))];if(view<=-3&&oldOrg!==orgs[-view-3])view=-1;
 connected=true;render()}catch(e){connected=false;render();notify(delegated?'Нет связи с сервером':'Нет связи с локальной консолью')}}
async function run(op,args={}){
 if(busy)return notify('Дождитесь завершения операции');
 busy=true;$('sync').disabled=true;$('sync').textContent='Выполняется…';
 try{await api(op,args);modal.close();await load();if(op==='all'||op==='check')notify('Сбор завершён. Проверьте результаты в таблице.')}
 catch(e){if(modal.open) $('err').textContent=e.message;else notify(e.message)}
 finally{busy=false;$('sync').disabled=false;$('sync').innerHTML=icon(4)+' Собрать всё'}
}
function change(v){net='';view=v;$('search').value='';$('status').value='';render()}
const state=r=>r.error?2:r.success?1:0, names=['Нет данных','Успешно','Ошибка'];
function render(){
 const pending=modal.querySelector('[data-pending="1"]');
 if(modal.open&&pending){
  const pc=rows.find(x=>x.id===Number(pending.dataset.id));
  if(!pc||(!pc.ssh_pending&&!pc.ssh_result)){
   delete pending.dataset.pending;pending.classList.remove('up');pending.classList.add('error');
   pending.textContent='Заявка отменена или привязка изменена. Повторите проверку.'
  }else if(!pc.ssh_pending&&pc.ssh_result){
   pending.textContent=pc.ssh_result;
   if(pc.probed){
    delete pending.dataset.pending;
    pending.classList.toggle('up',pc.link==='up');
    pending.classList.toggle('error',pc.link!=='up');
    pending.textContent+=' '+(pc.link==='up'?'Проверено. Вход по SSH работает.':pc.ssh_hint||'Проверьте соединение повторно.')
   }
  }else if(pc.ssh_pending&&pc.ssh_until<Date.now()/1000){
   pending.textContent='Срок заявки истёк. Проверьте связь по HTTPS и повторите проверку.';
   pending.classList.remove('up');pending.classList.add('error');
   delete pending.dataset.pending
  }
 }
 if(modal.open&&$('check')){
  const pc=rows.find(x=>x.id===Number(modal.dataset.id));
  if(pc){
   if($('liveLink'))$('liveLink').textContent=channel(pc);
   if($('whenChecked'))$('whenChecked').textContent=date(pc.probed);
   if($('whenSeen'))$('whenSeen').textContent=last(pc)
  }else modal.close()
 }
 renderHub();
 const counts=groups.map((_,i)=>rows.filter(r=>r.site===i).length), journal=view===-2;
 const nav=(v,n,title,count='')=>'<button data-view="'+v+'" class="'+(view===v?'active':'')+'">'+icon(n)+esc(title)+'<b>'+count+'</b></button>';
 $('nav').innerHTML=nav(-1,0,'Компьютеры',rows.length)+nav(-2,1,'Журнал',!delegated&&errorCount?errorCount:'');
 const tree=view==='tree', admins=view==='admins',updatesPage=view==='updates';
 $('updates').classList.toggle('active',updatesPage);$('updatePage').hidden=!updatesPage;
 $('admins').classList.toggle('active',admins);
 $('adminPage').hidden=!admins;
 if(!admins)$('adminPage').replaceChildren();
 $('organizations').innerHTML=icon(2)+'Организации<b>'+orgs.filter(o=>o!=='Без организации').length+'</b>';
 $('organizations').classList.toggle('active',tree);
 $('treePage').hidden=!tree;
 $('list').closest('article').hidden=tree||admins||updatesPage;
 $('sites').innerHTML=orgs.flatMap(o=>sites.filter(s=>s.org===o).map(s=>nav(s.id,2,groups[s.id],counts[s.id]))).join('');
 if(delegated)logTab='events';
 const isErrTab=journal&&logTab==='errors'&&!delegated;
 $('title').textContent=journal?(isErrTab?'Журнал ошибок':'Журнал действий'):groups[view]|| orgs[-view-3]||'Компьютеры';
 const isCatalog=!journal&&!tree&&!admins&&!updatesPage;
 $('viewSwitch').hidden=journal||admins||updatesPage;
 $('asTable').setAttribute('aria-pressed',String(!tree));
 $('asTree').setAttribute('aria-pressed',String(tree));
 $('logBar').hidden=!journal;
 $('logTabs').hidden=delegated;
 $('logTabEvents').setAttribute('aria-selected',String(!isErrTab));
 $('logTabErrors').setAttribute('aria-selected',String(isErrTab));
 $('logTabErrors').textContent=errorCount?'Журнал ошибок ('+errorCount+')':'Журнал ошибок';
 $('logKind').hidden=isErrTab;
 $('errKind').hidden=!isErrTab;
 $('copyErrors').hidden=!isErrTab;
 $('downloadErrors').hidden=!isErrTab;
 $('clearErrors').hidden=!isErrTab;
 $('certWarn').hidden=delegated||!server.receiving||server.certDaysLeft===null||server.certDaysLeft===undefined||server.certDaysLeft>30||admins||updatesPage;
 if(!$('certWarn').hidden){
  $('certWarn').innerHTML='<span>Сертификат HTTPS истекает '+esc(date(server.certExpires))+' (осталось '+server.certDaysLeft+' дн.).</span><button type="button" id="warnRenew">Обновить сертификат</button>';
  $('warnRenew').onclick=manage
 }
 for(const id of ['hub','network','bar','actions','cards'])$(id).style.display=isCatalog?'':'none';
 if(!isCatalog)$('bulk').hidden=true;
 $('note').textContent=journal?(isErrTab?'Последние 200 ошибок. Пароли, ключи и содержимое терминала не записываются.':'Последние 200 событий.'):'Проверка SSH примерно раз в минуту. «Нет связи» может означать отключение ПК, сбой сети, ViPNet или SSH.';
 if(updatesPage){$('title').textContent='Обновления';$('note').textContent='';return}
 if(admins){$('title').textContent='Администраторы';$('note').textContent='';return}
 if(tree){
  $('title').textContent='Организации';$('note').textContent='';
  if(!$('orgList')||$('treePage').dataset.rev!==revision)drawTree();else updateTree();
  return
 }
 $('treePage').replaceChildren();
 if(journal){
  $('logSearch').value=logFilter.q;$('logKind').value=logFilter.kind;$('errKind').value=errorKindFilter;
  if(isErrTab){
   if(!errorsLoaded||errorsDirty)loadErrors();else drawErrors();
  }else drawLog();
  return
 }
 const totals=orgs.map((org,i)=>{
  const loc=sites.filter(s=>s.org===org);
  return [-3-i,org,loc.reduce((n,s)=>n+counts[s.id],0),loc.map(s=>s.place+' — '+counts[s.id]).join(' / ')]
 });
 $('cards').innerHTML=[[-1,'Всего компьютеров',rows.length,'Организаций · '+orgs.filter(o=>o!=='Без организации').length+' / Площадок · '+new Set(sites.filter(s=>s.org!=='Без организации').map(s=>s.place)).size],...totals].map(([v,t,n,s],i)=>'<button data-view="'+v+'" class="'+(v===view?'chosen':'')+'"><i>'+icon(i?2:0)+'</i>'+esc(t)+'<strong>'+n+'</strong><span>'+esc(s)+'</span></button>').join('');
 const q=$('search').value.toLowerCase(),st=$('status').value;
 const base=rows.filter(r=>(view===-1||r.site===view||view<=-3&&siteFor(r.site).org===orgs[-view-3])&&(!st||names[state(r)]===st)&&[groups[r.site],sectorName(r),r.room,r.person,r.label,r.host,r.vpn_id,r.vpn_expected,...Object.values(JSON.parse(r.vpn_info)),...Object.values(JSON.parse(r.info))].join(' ').toLowerCase().includes(q));
 const matchNet=(r,key)=>!key?true:key==='help'?needsHelp(r):link(r)===key||((key==='error'||key==='down')&&sshLink(r)===key);
 const filtered=base.filter(r=>matchNet(r,net));
 const netOpts={'':'Все',help:'Нужна помощь',...links};
 $('network').innerHTML=Object.entries(netOpts).map(([key,title])=>
 '<button data-net="'+key+'" class="'+(net===key?'selected ':'')+key+'">'+(key?'● ':'')+title+' <b>'+(key?base.filter(r=>matchNet(r,key)).length:base.length)+'</b></button>').join('');
 visible=filtered;
 chosen=new Set(visible.filter(r=>chosen.has(r.id)).map(r=>r.id));
 $('count').textContent='Найдено: '+filtered.length;
 $('list').innerHTML=filtered.length?'<table><thead><tr><th><input type="checkbox" id="pickAll" aria-label="Выбрать все видимые"> Компьютер</th><th>Орг. · Площадка</th><th>Связь · Был в сети</th><th>Канал и ViPNet</th><th>Последний сбор</th><th>Доступ</th></tr></thead><tbody>'+filtered.map(r=>{
 const a=JSON.parse(r.info),s=sshLink(r),hf=httpsFresh(r);
 const sshPill=r.is_local?'<span class="badge local">● Локально</span>':'<button type="button" class="badge sshPill '+s+'" data-help="'+r.id+'" title="'+esc(r.ssh_hint||'Нажмите, чтобы проверить связь')+'">● '+esc(s==='up'?'SSH ✓':s==='unknown'?'SSH ?':'SSH: '+links[s])+'</button>';
 const httpsPill=r.paired?'<span class="badge httpsPill '+(hf?'up':'error')+'" title="Отчёт HTTPS · '+esc(date(r.reported))+'">HTTPS '+(hf?'✓':'✕')+'</span>':'';
 return '<tr data-id="'+r.id+'" tabindex="0"><td><div><input type="checkbox" class="pick" value="'+r.id+'" aria-label="Выбрать '+esc(r.host)+'"><div class="identity"><b>'+esc(r.label||a.hostname||r.host)+'</b>'+(r.room?'<br><span>Каб. '+esc(r.room)+'</span>':'')+(r.person?'<br><span class="who">'+esc(r.person)+'</span>':'')+'<br><span>'+esc(r.host.startsWith('pending-')?'Ожидает привязки (IP определится сам)':r.host)+(a.distro?' · '+esc(a.distro):'')+'</span></div></div></td><td>'+esc(groups[r.site])+(r.sector?'<br><span class="who">'+esc(sectorName(r))+'</span>':'')+'</td><td><div class="chRow">'+sshPill+httpsPill+'</div><span title="'+esc(r.seen?date(r.seen):'')+'">'+esc(last(r))+'</span></td><td>'+shortChannel(r)+'</td><td><span class="badge s'+state(r)+'">● '+esc(r.error||names[state(r)])+'</span><br><span title="'+esc(date(r.checked))+'">'+esc(r.checked?relTime(r.checked):'—')+'</span></td><td><button '+sshAttr(r)+' data-ssh="'+r.id+'">'+icon(3)+' SSH</button></td></tr>'
 }).join('')+'</tbody></table>':'<div class="empty"><h2>'+(rows.length?'Совпадений нет':(delegated?'Нет доступных ПК':'Добавьте первый компьютер'))+'</h2><p>'+(rows.length?'Измените фильтры или строку поиска.':(delegated?'Проверьте назначенные права у владельца.':'Укажите адрес или псевдоним из ~/.ssh/config и выберите площадку.'))+'</p></div>'
 refreshChoice()
}
function drawLog(){
 const q=logFilter.q.trim().toLowerCase(),kind=logFilter.kind;
 const shown=events.filter(e=>(!kind||logCategory(e.event)===kind)&&(!q||e.event.toLowerCase().includes(q)));
 $('logCount').textContent='Показано: '+shown.length+' из '+events.length;
 $('list').innerHTML=shown.length?'<table><tr><th>Время</th><th>Событие</th></tr>'+shown.map(e=>'<tr><td>'+date(e.at)+'</td><td>'+esc(e.event)+'</td></tr>').join('')+'</table>':'<div class="empty"><h2>Записей не найдено</h2><p>Измените фильтр или очистите строку поиска.</p></div>'
}
function filteredErrors(){
 const q=logFilter.q.trim().toLowerCase();
 return errorRows.filter(e=>(!errorKindFilter||e.kind===errorKindFilter)&&(!q||[e.host,e.source,e.summary,e.detail,e.kind].join(' ').toLowerCase().includes(q)))
}
async function loadErrors(){
 if(delegated)return;
 try{
  errorsDirty=false;
  const data=await api('error-log');
  errorRows=Array.isArray(data.errors)?data.errors:[];
  errorsLoaded=true;
  if(view===-2&&logTab==='errors')drawErrors()
 }catch(e){
  if(view===-2&&logTab==='errors')$('list').innerHTML='<div class="empty"><h2>Не удалось загрузить журнал ошибок</h2><p>'+esc(e.message)+'</p></div>'
 }
}
function drawErrors(){
 const shown=filteredErrors();
 $('logCount').textContent='Ошибок: '+shown.length+' из '+errorRows.length;
 $('copyErrors').disabled=!rows.length&&!shown.length;
 $('downloadErrors').disabled=!rows.length&&!shown.length;
 $('clearErrors').disabled=!errorRows.length;
 $('list').innerHTML=shown.length?'<table class="errTable"><tr><th>Время</th><th>Тип</th><th>Источник</th><th>ПК</th><th>Описание и детали</th></tr>'+shown.map(e=>{
  const k=ERR_KIND_LABEL[e.kind]||e.kind;
  const detail=e.detail?'<pre class="errDetail">'+esc(e.detail)+'</pre>':'';
  return '<tr><td>'+date(e.at)+'</td><td><span class="badge errKind '+esc(e.kind)+'">'+esc(k)+'</span></td><td><code>'+esc(e.source)+'</code></td><td>'+esc(e.host||'—')+'</td><td class="errMsg"><b>'+esc(e.summary)+'</b>'+detail+'</td></tr>'
 }).join('')+'</table>':'<div class="empty"><h2>Ошибок нет</h2><p>'+(errorRows.length?'Измените фильтр или очистите строку поиска.':'Новые ошибки SSH, сбора и системы появятся здесь автоматически.')+'</p></div>'
}
function formatErrorReport(list){
 const lines=[
  'NodeHarbor · Журнал ошибок',
  'Сформировано: '+new Date().toLocaleString('ru-RU'),
  'Сервер: '+(server.name||'—'),
  'HTTPS приём: '+(server.receiving?'включён':'выключен')+(server.certDaysLeft!==null&&server.certDaysLeft!==undefined?' · сертификат: '+server.certDaysLeft+' дн.':''),
  '',
  '=== Сводка ПК ('+rows.length+') ==='
 ];
 for(const r of rows){
  lines.push([
   '#'+r.id,
   'host='+r.host,
   'peer_ip='+(r.peer_ip||'-'),
   'paired='+(r.paired?'yes':'no'),
   'ssh_key='+(r.nodeFP?'yes':'no'),
   'sshuser='+(r.sshuser||'-'),
   'link='+(r.link||'-'),
   'probed='+(r.probed?date(r.probed):'-'),
   'reported='+(r.reported?date(r.reported):'-'),
   r.ssh_hint?'ssh_hint='+r.ssh_hint:'',
   r.ssh_diag?'ssh_diag='+r.ssh_diag:'',
   r.error?'error='+r.error:''
  ].filter(Boolean).join(' | '))
 }
 lines.push('','=== Записи ошибок ('+list.length+') ===');
 if(!list.length)lines.push('(нет записей по текущему фильтру)');
 for(const e of list){
  lines.push('['+date(e.at)+'] ['+e.kind+'/'+e.source+'] '+(e.host?e.host+' · ':'')+e.summary);
  if(e.detail)lines.push('  '+e.detail.replaceAll('\n','\n  '))
 }
 return lines.join('\n')
}
function refreshChoice(){
 const n=chosen.size;
 $('bulk').hidden=!n;
 $('bulkCount').textContent=n?'Выбрано · '+n:'Все видимые';
 $('mark').checked=n>0&&n===visible.length;
 $('mark').indeterminate=n>0&&n<visible.length;
 $('mark').disabled=!visible.length;
 if($('pickAll')){
  $('pickAll').checked=n>0&&n===visible.length;
  $('pickAll').indeterminate=n>0&&n<visible.length;
  $('pickAll').disabled=!visible.length
 }
 $('online').disabled=!visible.some(r=>sshLink(r)==='up');
 $('clear').disabled=!n;
 $('arrange').disabled=!n||!connected;
 $('selected').disabled=!n||!connected||busy||visible.some(r=>chosen.has(r.id)&&r.file_only);
 $('selected').textContent='Собрать выбранные'+(n?' · '+n:'');
 $('multi').disabled=!n||!connected;checkSelection($('multi'),visible.filter(r=>chosen.has(r.id)));
 $('multi').innerHTML=icon(3)+' Мульти-SSH'+(n?' · '+n:'');
 document.querySelectorAll('.pick').forEach(el=>{
  el.checked=chosen.has(+el.value);
  el.closest('tr').classList.toggle('picked',el.checked);
 })
}
function choose(items){chosen=new Set(items.map(r=>r.id));refreshChoice()}
$('mark').onchange=e=>choose(e.target.checked?visible:[]);
$('online').onclick=()=>choose(visible.filter(r=>link(r)==='up'));
$('clear').onclick=()=>choose([]);
$('multi').onclick=()=>{
 confirmSSH(visible.filter(r=>chosen.has(r.id)))
};
function confirmSSH(selected){
 const ids=selected.map(r=>r.id);
 if(!ids.length)return;
 show('Мульти-SSH · '+ids.length+' ПК',
  '<p>Проверьте адреса перед подключением. Для каждого ПК откроется отдельный терминал внутри программы.</p><div class="targets">'+
  selected.map(r=>'<div><span class="'+link(r)+'">●</span><div><b>'+esc(r.host)+'</b><br>'+esc(groups[r.site])+(r.label?' · '+esc(r.label):'')+'</div></div>').join('')+
  '</div><p>В общей строке можно отправить команду отмеченным ПК. Внутри каждой панели ввод раздельный.</p><button class="primary" id="openDesk">Открыть в программе</button>'+(!delegated&&server.tmux?' <button id="startGrid">Внешний tmux</button>':''));
 $('openDesk').onclick=()=>openDesk(selected);
 if($('startGrid'))$('startGrid').onclick=()=>run('multi',{ids})
}
function show(title,html){
 modal.innerHTML='<div class="line"><h2>'+esc(title)+'</h2><button id="close" aria-label="Закрыть">×</button></div><div class="modalBody">'+html+'<p id="err" role="alert"></p></div>';
 const help=document.createElement('button');
 help.textContent='Справка';help.className='contextHelp';
 help.dataset.guide=$('vBack')&&modal.contains($('vBack'))?'15':$('dropForm')||$('sectorForm')||$('planForm')||$('ownerForm')||$('planView')||$('orgForm')?'5':$('serverSettings')?'14':$('fixAll')?'3':$('vpnNode')?'8':$('interval')?'7':$('openDesk')||$('confirmLine')?'9':$('form')?'5':$('setup')?'2':'7';
 if($('transferPanel'))help.dataset.guide='16';
 $('close').before(help);
 const error=$('err');
 new MutationObserver(()=>{if(error.textContent&&error.isConnected)error.scrollIntoView({block:'nearest'})}).observe(error,{childList:true});

 $('close').onclick=()=>modal.close();modal.showModal()
}
$('add').onclick=()=>editor();
function editor(r){
 const editRevision=revision;
 const hints=r&&!delegated&&!r.is_local&&!r.pinned?reportedIPs(r).filter(ip=>ip!==r.host):[];
 const hintBar=hints.length?'<div class="ipHints"><span>IP из отчёта клиента:</span>'+hints.map(ip=>'<button type="button" class="ipHint" data-useip="'+esc(ip)+'">'+esc(ip)+'</button>').join('')+'</div>':'';
 show(r?'Изменить карточку':'Новый компьютер','<form id="form"><label>Организация · Площадка<select id="group">'+sites.map(s=>'<option value="'+s.id+'">'+esc(groups[s.id])+'</option>').join('')+'</select></label><label>Сектор<select id="pcSector"></select></label><label>Название ПК<input maxlength="80" id="label" placeholder="Любое название, например: Вторая ВМ"></label><label>SSH-адрес или IP<input '+(r?'required ':'')+'maxlength="253" id="host" placeholder="Заполнится сам после привязки или укажите IP"></label>'+hintBar+'<label>ФИО ответственного<input id="person" maxlength="160" autocomplete="off" placeholder="Необязательно"></label><label>Кабинет<input maxlength="40" id="room" placeholder="Например, 214А"></label><p>Можно указать любое название (включая кириллицу). Если оставить адрес пустым или указать произвольное имя, после привязки клиента по HTTPS его реальный IP подставится автоматически.</p><button class="primary">Добавить</button></form>');
 $('group').value=defaultSite();
 if(r){
  $('group').value=r.site;$('host').value=r.host;
  $('host').readOnly=delegated||!!r.is_local||!!r.pinned;
  $('room').value=r.room;$('person').value=r.person;$('label').value=r.label;document.querySelector('#form button.primary').textContent='Сохранить'
 }
 for(const btn of $('form').querySelectorAll('[data-useip]'))btn.onclick=()=>{$('host').value=btn.dataset.useip};
 bindSector('group','pcSector',r?.sector);
 if(restricted){$('group').disabled=$('pcSector').disabled=true;$('form').querySelector('p').textContent='При ограниченной видимости размещение меняет владелец.'}
 else if(r?.pinned){$('group').disabled=$('pcSector').disabled=true;$('form').querySelector('p').textContent='ПК закреплён. Для переноса снимите замок в разделе «Организации».'}
 $('form').onsubmit=e=>{
  e.preventDefault();
  const host=$('host').value.trim(),label=$('label').value.trim();
  if(!r&&!label&&!host){$('err').textContent='Укажите название ПК или SSH-адрес.';return}
  run(r?'edit':'add',{revision:editRevision,room:$('room').value.trim(),sector:+$('pcSector').value,id:r?.id,host,label,person:$('person').value.trim(),site:Number($('group').value)})
 }
};
function detail(id){
 modal.dataset.id=id;
 const r=rows.find(x=>x.id===id);
 if(!r)return;
 const a=JSON.parse(r.info);
 show(r.label||r.host,reportCard(r,a)+'<button class="primary" id="check">Собрать</button> <button id="ssh">SSH</button> <button id="edit">Изменить</button> '+(!delegated&&!r.is_local&&!r.paired&&server.receiving?'<button id="cardInvite">Привязать клиент</button> ':'')+(!delegated&&!r.is_local&&r.paired&&!r.nodeFP&&server.receiving?'<button id="cardRebindSSH">Перепривязать с SSH</button> ':'')+'<button id="del" class="danger">Удалить</button><div><button id="testAccess">Проверить SSH и сбор</button><p id="accessResult" role="status"></p></div>');
 if($('cardRebindSSH'))$('cardRebindSSH').onclick=e=>rebindWithSSH(r,e.currentTarget);
 if($('cardInvite'))$('cardInvite').onclick=()=>{
  const withSSH=confirm('Предложить управление по SSH в приглашении для '+r.host+'?\n\nОК — отчёты и SSH.\nОтмена — создать приглашение только для отчётов.');
  $('cardInvite').disabled=true;
  api('invite',{id:r.id,ssh:withSSH}).then(card=>{
   saveFile('nodeharbor-'+r.host+'.json',card);
   notify('Приглашение создано до '+date(card.expires)+(card.ssh?' · SSH '+card.ssh:''));
   return load()
  }).catch(e=>{$('err').textContent=e.message}).finally(()=>{if($('cardInvite'))$('cardInvite').disabled=false})
 };
 if($('pcHistory'))$('pcHistory').ontoggle=async e=>{
  if(!e.currentTarget.open)return;
  const box=$('pcEvents');box.textContent='Загружаем…';
  try{
   const {events:items}=await api('pc-events',{id:r.id});
   if(!box.isConnected)return;
   box.innerHTML=items.length?items.map(ev=>'<div class="evRow"><small>'+date(ev.at)+'</small><span>'+esc(ev.event)+'</span></div>').join(''):'<p>Событий по этому ПК пока нет.</p>'
  }catch(err){if(box.isConnected)box.textContent=err.message}
 };
 if(restricted&&$('pcHistory'))$('pcHistory').hidden=true;
 if(blockedSSH(r)){$('ssh').disabled=true;$('ssh').textContent='SSH недоступен'}
 if(r.file_only){
  $('testAccess').hidden=$('check').hidden=true;
  if(!delegated){
   const enable=document.createElement('button');enable.textContent='Разрешить опрос SSH';enable.id='enableNetwork';
   $('check').before(enable);
   enable.onclick=async()=>{
    if(!confirm('Разрешить серверу регулярно подключаться по SSH к '+r.host+'? Проверьте адрес и право на подключение.'))return;
    try{await api('enable-network',{id:r.id,host:r.host});await load();if(modal.open)detail(id)}catch(e){$('err').textContent=e.message}
   }
  }
 }
 bindReport(r);
 if(!blockedSSH(r)&&!r.is_local&&!delegated&&r.ssh_pending&&r.ssh_until>Date.now()/1000){
  sshOutcome(r,$('accessResult'),{pending:true,detail:'Ждём выполнения заявки по HTTPS.'})
 }
 $('testAccess').onclick=async e=>{
  const btn=e.currentTarget,output=$('accessResult');btn.disabled=true;
  delete output.dataset.pending;output.classList.remove('up','error');
  output.textContent='Проверяем вход и пробный сбор…';
  try{
   const report=await api('test-access',{id});
   sshOutcome(r,output,report)
  }catch(err){sshOutcome(r,output,{detail:err.message})}finally{btn.disabled=false}
 };
 $('edit').onclick=()=>editor(r);$('check').onclick=()=>collectRows([id],true);$('ssh').onclick=()=>openDesk([r]);$('del').onclick=()=>{if(confirm('Удалить '+r.host+' и его отчёт из реестра?'))run('delete',{id})}
}
document.onclick=e=>{
 if(e.target.id==='pickAll'){choose(e.target.checked?visible:[]);return}
 if(e.target.matches('.pick')){
  const id=+e.target.value;
  if(e.target.checked)chosen.add(id);else chosen.delete(id);
  refreshChoice();return
 }
 const b=e.target.closest('button'),tr=e.target.closest('tr[data-id]');
 if(b?.dataset.help){connectionHelp(rows.find(r=>r.id===+b.dataset.help));return}
 if(b?.hasAttribute('data-net')){net=b.dataset.net;render()}
 else if(b?.dataset.view)change(b.dataset.view==='tree'?'tree':+b.dataset.view);
 else if(b?.dataset.ssh)openDesk([rows.find(r=>r.id===+b.dataset.ssh)]);
 else if(tr)detail(+tr.dataset.id)
};
document.onkeydown=e=>{if(e.key==='Enter'&&e.target.matches('tr[data-id]'))detail(+e.target.dataset.id)};
$('search').oninput=render;$('status').onchange=render;
$('logSearch').oninput=()=>{logFilter.q=$('logSearch').value;if(logTab==='errors'&&!delegated)drawErrors();else drawLog()};
$('logKind').onchange=()=>{logFilter.kind=$('logKind').value;drawLog()};
$('errKind').onchange=()=>{errorKindFilter=$('errKind').value;drawErrors()};
$('logTabEvents').onclick=()=>{logTab='events';render()};
$('logTabErrors').onclick=()=>{if(delegated)return;logTab='errors';errorsDirty=true;render()};
$('copyErrors').onclick=async()=>{
 const text=formatErrorReport(filteredErrors());
 try{
  if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(text);
  else throw Error('fallback')
 }catch{
  const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
  document.body.append(ta);ta.select();document.execCommand('copy');ta.remove()
 }
 notify('Отчёт об ошибках скопирован')
};
$('downloadErrors').onclick=()=>{
 const text=formatErrorReport(filteredErrors());
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}));
 a.download='nodeharbor-errors.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
};
$('clearErrors').onclick=async()=>{
 if(!confirm('Очистить журнал ошибок?'))return;
 try{
  await api('error-clear');
  errorRows=[];errorCount=0;errorsLoaded=true;errorsDirty=false;
  drawErrors();await load();notify('Журнал ошибок очищен')
 }catch(e){notify(e.message)}
};
$('asTable').onclick=()=>{if(view==='tree')change(-1)};
$('asTree').onclick=()=>{if(view!=='tree'){treePick.clear();change('tree')}};
$('exportCSV').onclick=()=>{
 const safe=v=>{const s=String(v??'');return /^[=+\-@\t\r]/.test(s)?"'"+s:s};
 const cell=v=>'"'+safe(v).replaceAll('"','""')+'"';
 const head=['Организация','Площадка','Сектор','ФИО','Кабинет','Адрес','Описание','ОС','Статус SSH','HTTPS','Последний сбор','Последний ответ'];
 const body=visible.map(r=>{
  const a=JSON.parse(r.info),s=siteFor(r.site);
  return [s.org,s.place,sectorName(r),r.person,r.room,r.host,r.label,a.distro,links[sshLink(r)],r.paired?date(r.reported):'',r.error||names[state(r)],r.seen?date(r.seen):'']
 });
 const csv='\uFEFF'+[head,...body].map(line=>line.map(cell).join(';')).join('\r\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));
 a.download='nodeharbor-computers.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
};
$('sync').innerHTML=icon(4)+' Собрать всё';
$('sync').onclick=()=>{if(!rows.length)return notify('Сначала добавьте компьютер');if(confirm('Собрать сведения со всех ПК в реестре ('+rows.length+'), включая скрытые фильтрами?'))run('all')};
$('selected').onclick=()=>collectRows([...chosen],false);
setInterval(()=>{if(unlocked&&!document.hidden)load()},5000);
document.addEventListener('visibilitychange',()=>{if(unlocked&&!document.hidden)load()});

let bySector=false,sectors=[];
function sectorName(r){return sectors.find(s=>s.id===r.sector)?.name||'Без сектора'}
function sectorOptions(org){
 return '<option value="0">Без сектора</option>'+sectors.filter(s=>s.org===org).map(s=>'<option value="'+s.id+'">'+esc(s.name)+'</option>').join('')
}
function bindSector(groupId,selectId,current){
 const group=$(groupId),select=$(selectId);
 function update(value){
  const org=siteFor(+group.value)?.org;
  select.innerHTML=sectorOptions(org);
  select.value=sectors.some(s=>s.org===org&&s.id===+value)?value:0;
  select.disabled=!org||org==='Без организации'
 }
 update(current);group.onchange=()=>update(select.value)
}
function sectorEditor(site,item){
 const rev=revision, org=siteFor(site).org;
 const used=item&&rows.some(r=>r.sector===item.id);
 show(item?'Изменить сектор':'Новый сектор','<form id="sectorForm"><p>'+esc(org)+' · Все площадки</p><label>Название сектора<input id="sectorName" maxlength="60" required placeholder="Например, Бухгалтерия"></label><p>Сектор можно назначать компьютерам этой организации на любой площадке.</p>'+
 (item?(used?'<p>Удалить сектор можно после переноса всех его ПК.</p>':'<button type="button" class="danger" id="removeSector">Удалить пустой сектор</button>'):'')+
 '<div class="line"><button type="button" id="backTree">← К дереву</button><button class="primary" id="saveSector">Сохранить</button></div></form>');
 $('sectorName').value=item?.name||'';
 $('sectorName').focus();
 $('backTree').onclick=directoryPanel;
 async function save(mode){
  try{
   await api('sector',{mode,site,id:item?.id,name:$('sectorName').value.trim(),revision:rev});
   bySector=true;await load();directoryPanel();
   const block=$('orgList').querySelector('[data-branch="o'+site+'"]');
   if(block){block.open=true;block.scrollIntoView({block:'nearest'})}
  }catch(e){if($('err'))$('err').textContent=e.message}
 }
 $('sectorForm').onsubmit=e=>{e.preventDefault();save(item?'rename':'create')};
 if($('removeSector'))$('removeSector').onclick=()=>{if(confirm('Удалить пустой сектор «'+item.name+'»?'))save('delete')}
}

let layout=localStorage.getItem('orbitLayout')||'compact';
if(!['compact','columns','diagram'].includes(layout))layout='compact';
function lockIcon(locked){
 return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0'+(locked?'v3':'')+'M12 14v3"/></svg>'
}
function wireDrag(){
 const list=$('orgList');
 let drag=null,hover=null;
 function clear(){hover?.classList.remove('landing');hover=null}
 function stop(){clear();list.querySelector('.moving')?.classList.remove('moving');drag=null}
 list.ondragstart=e=>{
  const leaf=e.target.closest('[data-leaf]');
  if(!leaf||leaf.draggable!==true){e.preventDefault();return}
  drag={id:+leaf.dataset.leaf,revision};
  e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',leaf.dataset.leaf);
  leaf.classList.add('moving')
 };
 list.ondragover=e=>{
  if(!drag)return;
  const target=e.target.closest('[data-branch]');
  if(!target){clear();return}
  e.preventDefault();e.dataTransfer.dropEffect='move';
  if(hover!==target){clear();hover=target;hover.classList.add('landing')}
 };
 list.ondragleave=e=>{if(!list.contains(e.relatedTarget))clear()};
 list.ondragend=stop;
 list.ondrop=e=>{
  e.preventDefault();
  const target=e.target.closest('[data-branch]'),source=drag;stop();
  if(!source||!target)return;
  const r=rows.find(pc=>pc.id===source.id);
  if(!r||r.pinned||revision!==source.revision)return notify('Реестр изменился. Повторите перенос.');
  const key=target.dataset.branch;
  const [id,unit]=key.slice(1).split('-').map(Number);
  const org=siteFor(id).org;
  const same=org===siteFor(r.site).org;
  const sector=key[0]==='u'?unit:same?r.sector:0;
  const choices=sites.filter(s=>s.org===org);
  async function move(site){
   if(site===r.site&&sector===r.sector)return notify('ПК уже находится здесь');
   try{
    await api('drop',{...source,site,sector});
    treePick.delete(r.id);
    if($('dropForm')&&modal.open)modal.close();
    await load();
    if(view==='tree'){
     const leaf=$('orgList').querySelector('[data-leaf="'+r.id+'"]');
     for(let el=leaf;el;el=el.parentElement)if(el.tagName==='DETAILS')el.open=true;
     if(leaf){leaf.scrollIntoView({block:'nearest'});leaf.classList.add('arrived')}
    }
    notify(r.host+' → '+groups[site]+' · '+sectorName({sector}))
   }catch(err){if(modal.open&&$('dropForm'))$('err').textContent=err.message;else notify(err.message)}
  }
  if(key[0]==='s')return move(id);
  if(same&&key[0]==='u')return move(r.site);
  if(choices.length===1)return move(choices[0].id);
  show('Выберите площадку','<form id="dropForm"><p>'+esc(r.host)+' → '+esc(org)+' · '+esc(sectorName({sector}))+'</p><label>Площадка<select id="dropSite">'+choices.map(s=>'<option value="'+s.id+'">'+esc(s.place)+'</option>').join('')+'</select></label><button class="primary">Перенести</button></form>');
  $('dropForm').onsubmit=e=>{e.preventDefault();move(+$('dropSite').value)}
 };
 for(const btn of list.querySelectorAll('[data-lock]'))btn.onclick=async()=>{
  btn.disabled=true;
  try{
   const r=rows.find(pc=>pc.id===+btn.dataset.lock);
   await api('pin',{revision,id:r.id,pinned:!r.pinned});
   treePick.delete(r.id);await load();
   notify(r.host+(r.pinned?' · Замок снят':' · Размещение закреплено'))
  }catch(e){btn.disabled=false;notify(e.message)}
 }
}

const treeFilter={q:'',field:'any',status:'',pin:''};
const treeFields={any:'Все поля',host:'Имя или адрес',person:'ФИО',room:'Кабинет',org:'Организация',place:'Площадка',sector:'Сектор'};
function matchPC(r){
 const f=treeFilter,site=siteFor(r.site),info=JSON.parse(r.info);
 const fields={host:[r.host,r.label,info.hostname,info.interfaces,info.firstVirtualIp,info.firewallIp].join(' '),person:r.person,room:r.room,org:site.org,place:site.place,sector:sectorName(r)};
 const text=f.field==='any'?Object.values(fields).join(' '):fields[f.field];
 return (!f.status||(f.status==='help'?needsHelp(r):link(r)===f.status))&&(!f.pin||String(r.pinned)===f.pin)&&f.q.trim().toLowerCase().split(/\s+/).every(w=>String(text||'').toLowerCase().includes(w))
}
function treeFilters(){
 const opts=obj=>Object.entries(obj).map(([v,n])=>'<option value="'+v+'">'+n+'</option>').join('');
 return '<div id="treeFilters"><select id="tfField" aria-label="Поле поиска">'+opts(treeFields)+'</select><input id="tfSearch" type="search" aria-label="Поиск в дереве" placeholder="Поиск в дереве…"><select id="tfStatus" aria-label="Статус"><option value="">Все статусы</option><option value="help">Нужна помощь</option>'+opts(links)+'</select><select id="tfPin" aria-label="Закрепление"><option value="">Все замки</option><option value="1">Закреплены</option><option value="0">Свободны</option></select><button id="tfClear">Сбросить</button><span id="tfCount"></span></div>'
}
let updateTree=()=>{};
function setupTree(branches,tick){
 const ui=$('orgList'),boxes=[...ui.querySelectorAll('[data-tree]')];
 const leaves=new Map(boxes.map(b=>[+b.dataset.tree,b.closest('.leaf')]));
 const original=new Map(branches);
 let filtered=false;
 updateTree=()=>{
  const active=!!(treeFilter.q.trim()||treeFilter.status||treeFilter.pin);
  const hits=new Set();
  for(const r of rows){
   const el=leaves.get(r.id);if(!el)continue;
   const status=el.querySelector('[data-state]'),s=link(r);
   status.textContent='● '+links[s];status.className='nodeState '+s;
   if(r.ssh_hint&&sshLink(r)!=='unknown'&&!blockedSSH(r)){
    status.textContent=s==='agent'?'Отчёт ✓ · SSH ✕':r.ssh_hint.startsWith('Вход')?'Вход отклонён':r.ssh_hint.startsWith('Ключ')?'Сверьте ключ':r.ssh_hint.startsWith('Имя')?'Имя не найдено':r.ssh_hint.startsWith('Порт')?'Порт закрыт':r.ssh_hint.startsWith('Ошибка настроек')?'Ошибка настроек SSH':'Нет связи SSH';
    status.classList.add('error')
   }
   status.title=r.ssh_hint||'Проверить связь · последний ответ '+last(r);
   status.onclick=()=>connectionHelp(r);
   el.hidden=active&&!matchPC(r);
   if(el.hidden)treePick.delete(r.id);else hits.add(r.id)
  }
  for(const el of ui.querySelectorAll('details .limb>details')){
   const key=el.dataset.branch;
   const list=original.get(key).filter(r=>hits.has(r.id));
   branches.set(key,list);el.hidden=active&&!list.length;
   if(active&&!filtered)el.open=true;
   el.querySelector('[data-unitcount]').textContent=list.length
  }
  for(const el of ui.querySelectorAll(':scope>details')){
   const total=el.querySelectorAll('.leaf:not([hidden])').length;
   el.hidden=active&&!total;el.querySelector('summary em').textContent=total+' ПК';
   if(active&&!filtered)el.open=true;
   for(const b of el.querySelectorAll('[data-shift]'))b.disabled=!!active||b.dataset.edge==='1'
  }
  filtered=active;
  $('tfCount').textContent='ПК · '+hits.size+' из '+rows.length;
  $('tfEmpty').hidden=!(active&&!hits.size);
  $('fold').textContent=ui.querySelector('details[open]')?'Свернуть всё':'Развернуть всё';
  tick()
 };
 for(const [id,key] of [['tfField','field'],['tfSearch','q'],['tfStatus','status'],['tfPin','pin']]){
  $(id).value=treeFilter[key];
  $(id).oninput=()=>{treeFilter[key]=$(id).value;filtered=false;updateTree()}
 }
 $('tfClear').onclick=()=>{Object.assign(treeFilter,{q:'',field:'any',status:'',pin:''});drawTree()};
 for(const b of ui.querySelectorAll('[data-shift]'))b.onclick=async e=>{
  e.preventDefault();
  const i=+b.dataset.index,j=i+(+b.dataset.shift);
  if(j<0||j>=orgs.length)return;
  const order=[...orgs];[order[i],order[j]]=[order[j],order[i]];
  b.disabled=true;
  try{await api('reorder',{order,revision});await load();$('orgList')?.querySelector('[data-index="'+j+'"]')?.scrollIntoView({block:'nearest'})}
  catch(err){notify(err.message);b.disabled=false}
 };
 for(const b of ui.querySelectorAll('[data-tree-ssh]'))b.onclick=()=>{
  const pc=rows.find(r=>r.id===+b.dataset.treeSsh);if(pc)openDesk([pc])
 };
 $('treeSSH').onclick=()=>{
  const selected=rows.filter(r=>treePick.has(r.id));
  if(selected.length===1)openDesk(selected);else if(selected.length)confirmSSH(selected)
 };
 for(const [id,pinned] of [['pinMany',true],['unpinMany',false]]){
  $(id).onclick=async()=>{
   const ids=rows.filter(r=>treePick.has(r.id)&&!!r.pinned!==pinned).map(r=>r.id);
   if(!ids.length)return;
   if(!confirm((pinned?'Закрепить ПК':'Снять замки с ПК')+' · '+ids.length+'?'))return;
   try{await api('bulk-pin',{revision,ids,pinned});await load();notify((pinned?'Закреплено ПК · ':'Снято замков · ')+ids.length)}
   catch(err){notify(err.message)}
  }
 }
 updateTree()
}

let treePick=new Set();
$('organizations').onclick=()=>{if(view!=='tree')treePick.clear()};
$('arrange').onclick=()=>{Object.assign(treeFilter,{q:'',field:'any',status:'',pin:''});treePick=new Set(chosen);directoryPanel()};
function directoryPanel(){
 if(modal.open)modal.close();
 if(outdated)return show('Требуется перезапуск NodeHarbor','<p>'+restartMessage+'</p>');
 if(view!=='tree'){change('tree');return}
 drawTree()
}
function drawTree(){
 $('treePage').dataset.rev=revision;
 if(outdated)return show('Требуется перезапуск NodeHarbor','<p>'+restartMessage+'</p>');
 const folded=new Set(Array.from(document.querySelectorAll('#orgList details:not([open])'),x=>x.dataset.branch));
 const scroll=$('orgList')?.scrollTop||0;
 const perSite=groups.map(()=>[]);
 rows.forEach(r=>perSite[r.site].push(r));
 treePick=new Set(rows.filter(r=>treePick.has(r.id)).map(r=>r.id));
 const branch=key=>'<details data-branch="'+key+'" '+(folded.has(key)?'':'open')+'>';
 const branches=new Map();
 function leaf(r){
  const sub=[r.label?r.host:'',bySector?siteFor(r.site).place:sectorName(r)].filter(Boolean).join(' · ');
  const lockTitle=r.pinned?'Открепить ПК':'Закрепить ПК';
  return '<div class="leaf" data-leaf="'+r.id+'" draggable="'+(!restricted&&!r.pinned)+'"><i class="grip" aria-hidden="true">⠿</i><label><input type="checkbox" data-tree="'+r.id+'"><span><b>'+esc(r.label||r.host)+'</b><small>'+esc(sub)+'</small></span></label><span>'+esc(r.person||'ФИО не указано')+'</span><span class="roomTag">'+(r.room?'Каб. '+esc(r.room):'Каб. —')+'</span><button type="button" data-state></button><button class="treeConnect" '+sshAttr(r)+' data-tree-ssh="'+r.id+'">'+icon(3)+'SSH</button><button data-person="'+r.id+'">ФИО и каб.</button><button type="button" class="pin" data-lock="'+r.id+'" title="'+lockTitle+'" aria-label="'+lockTitle+' '+esc(r.host)+'" aria-pressed="'+!!r.pinned+'">'+lockIcon(r.pinned)+'</button></div>'
 }
 const body=orgs.map((org,index)=>{
  const places=sites.filter(s=>s.org===org),id=places[0].id,holding=org==='Без организации';
  const members=places.flatMap(s=>perSite[s.id]);
  const unitView=bySector&&!holding;
  const units=unitView?[...sectors.filter(s=>s.org===org),...(!restricted||places.some(s=>s.unassigned)?[{id:0,name:'Без сектора'}]:[])]:places;
  const arrows=[-1,1].map(n=>'<button data-shift="'+n+'" data-index="'+index+'" data-edge="'+(index+n<0||index+n>=orgs.length?1:0)+'" title="Переместить '+(n<0?'выше':'ниже')+'">'+(n<0?'↑':'↓')+'</button>').join('');
  return branch('o'+id)+'<summary>'+icon(2)+'<strong>'+esc(org)+'</strong><em>'+members.length+' ПК</em><span class="rankBtns">'+arrows+'</span>'+
    (holding?'':'<button data-rename="'+id+'">Переименовать</button><button data-newsite="'+id+'">＋ Площадка</button><button data-unit="'+id+'">＋ Сектор</button>')+'</summary><div class="limb">'+
   units.map(s=>{
    const list=unitView?members.filter(r=>r.sector===s.id):perSite[s.id];
    const key=unitView?'u'+id+'-'+s.id:'s'+s.id;
    branches.set(key,list);
    const edit=unitView?(s.id?'<button data-unit="'+id+'" data-unitid="'+s.id+'">Изменить</button>':''):(holding?'':'<button data-edit="'+s.id+'">Изменить</button>');
    return branch(key)+'<summary><input type="checkbox" aria-label="Выбрать ветку" data-branchpick="'+key+'" '+(unitView?'data-allsector':'data-allsite')+'="'+s.id+'"><b>'+esc(unitView?s.name:s.place)+'</b><small><span data-unitcount>'+list.length+'</span> ПК'+(unitView?'':' · CSV '+esc(s.code))+'</small>'+edit+'</summary><div class="limb">'+
     (list.map(leaf).join('')||'<p>Компьютеров пока нет</p>')+'</div></details>'
   }).join('')+'</div></details>'
 }).join('');
 $('treePage').innerHTML='<div id="hierarchy" class="'+layout+'"><div class="treeActions"><div class="switchTree"><button id="bySite" aria-pressed="'+!bySector+'">По площадкам</button><button id="bySector" aria-pressed="'+bySector+'">По секторам</button></div><button class="primary" id="newOrg">＋ Добавить организацию</button><button id="mergeOrg">Объединить организации</button><button id="fold">Свернуть всё</button></div>'+
 '<div id="treeModes"><span>Нажмите на статус ПК, чтобы проверить связь</span><div class="switchTree">'+[['compact','Компактно'],['columns','Колонки'],['diagram','Схема']].map(([key,title])=>'<button data-layout="'+key+'" aria-pressed="'+(layout===key)+'">'+title+'</button>').join('')+'</div></div>'+
 treeFilters()+'<p id="tfEmpty" hidden>Совпадений нет. Измените условия или сбросьте фильтр.</p><div id="orgList">'+body+'</div><div class="treeActions" id="treeBar"><b id="treeCount"></b><button id="treeSSH" class="primary">SSH</button><button id="pinMany">Закрепить</button><button id="unpinMany">Снять замки</button><button id="assignPC">Назначить сектор</button><button id="movePC">Перенести</button><button id="detachPC">Отделить</button><button class="primary" id="splitPC">Создать из выбранных</button><button id="resetTree">Снять выбор</button></div></div>';
 for(const b of $('treePage').querySelectorAll('[data-layout]'))b.onclick=()=>{layout=b.dataset.layout;localStorage.setItem('orbitLayout',layout);drawTree()};
 wireDrag();
 $('orgList').scrollTop=scroll;
 $('bySite').onclick=()=>{bySector=false;directoryPanel()};
 $('bySector').onclick=()=>{bySector=true;directoryPanel()};
 for(const btn of $('orgList').querySelectorAll('[data-unit]'))btn.onclick=e=>{
  e.preventDefault();sectorEditor(+btn.dataset.unit,sectors.find(s=>s.id===+btn.dataset.unitid))
 };
 $('newOrg').onclick=()=>orgEditor('create');
 $('mergeOrg').disabled=orgs.filter(o=>o!=='Без организации').length<2;
 $('mergeOrg').onclick=()=>planForm('merge');
 $('fold').onclick=()=>{
  const all=[...$('orgList').querySelectorAll('details')],open=!all.some(el=>el.open);
  all.forEach(el=>el.open=open);$('fold').textContent=open?'Свернуть всё':'Развернуть всё'
 };
 for(const [attr,mode] of [['rename','rename'],['newsite','add'],['edit','edit']]){
  for(const btn of $('orgList').querySelectorAll('[data-'+attr+']'))btn.onclick=e=>{e.preventDefault();orgEditor(mode,siteFor(+btn.dataset[attr]))}
 }
 for(const btn of $('orgList').querySelectorAll('[data-person]'))btn.onclick=()=>personEditor(rows.find(r=>r.id===+btn.dataset.person));
 function tick(){
  for(const box of $('orgList').querySelectorAll('[data-tree]'))box.checked=treePick.has(+box.dataset.tree);
  for(const box of $('orgList').querySelectorAll('[data-branchpick]')){
   const list=branches.get(box.dataset.branchpick),n=list.filter(r=>treePick.has(r.id)).length;
   box.disabled=!list.length;box.checked=!!n&&n===list.length;box.indeterminate=!!n&&!box.checked
  }
  $('treeBar').hidden=!treePick.size;
  $('treeCount').textContent='Выбрано ПК · '+treePick.size;
  const picked=rows.filter(r=>treePick.has(r.id));
  const locked=picked.filter(r=>r.pinned).length;
  for(const btn of $('treeBar').querySelectorAll('button'))btn.disabled=!treePick.size;
  $('pinMany').disabled=locked===picked.length;
  $('unpinMany').disabled=!locked;
  checkSelection($('treeSSH'),picked);
  $('treeSSH').textContent=picked.length>1?'Мульти-SSH · '+picked.length:'SSH';
  if(locked)for(const id of ['movePC','detachPC','assignPC','splitPC']){$(id).disabled=true;$(id).title='Сначала снимите замки'}
  else for(const id of ['movePC','detachPC','assignPC','splitPC'])$(id).title=''
 }
 $('orgList').onchange=e=>{
  const el=e.target,ids=el.dataset.tree?[+el.dataset.tree]:branches.get(el.dataset.branchpick).map(r=>r.id);
  ids.forEach(id=>el.checked?treePick.add(id):treePick.delete(id));tick()
 };
 $('resetTree').onclick=()=>{treePick.clear();tick()};
 for(const mode of ['move','split','detach','assign'])$(mode+'PC').onclick=()=>planForm(mode);
 setupTree(branches,tick)
}

function personEditor(r){
 show('Ответственный и кабинет','<form id="ownerForm"><p>'+esc(r.host)+' · '+esc(groups[r.site])+'</p><label>ФИО<input id="ownerName" maxlength="160" autocomplete="off"></label><label>Кабинет<input id="ownerRoom" maxlength="40" placeholder="214А"></label><p>Чтобы снять назначение, очистите поле и сохраните.</p><div class="line"><button type="button" id="backTree">← Назад</button><button class="primary">Сохранить</button></div></form>');
 $('ownerName').value=r.person;$('ownerRoom').value=r.room;
 $('backTree').onclick=directoryPanel;
 const rev=revision;
 $('ownerForm').onsubmit=async e=>{
  e.preventDefault();
  try{
   await api('owner',{id:r.id,revision:rev,room:$('ownerRoom').value.trim(),person:$('ownerName').value.trim()});
   await load();directoryPanel()
  }catch(err){$('err').textContent=err.message}
 }
}

function planForm(mode){
 const rev=revision;
 const names={assign:'Назначить сектор',move:'Перенести выбранные ПК',split:'Новая организация из выбранных ПК',detach:'Отделить компьютеры',merge:'Объединить организации'};
 const real=orgs.filter(o=>o!=='Без организации').map(o=>sites.find(s=>s.org===o));
 let fields='<p>Выбрано ПК · '+treePick.size+'</p>';
 if(mode==='assign'){
  const selection=rows.filter(r=>treePick.has(r.id));
  const companies=new Set(selection.map(r=>siteFor(r.site).org));
  if(companies.size!==1||companies.has('Без организации')){
   notify('Выберите ПК одной организации. Можно отметить несколько площадок.');return
  }
  const org=[...companies][0];

  fields+='<p>'+esc(org)+' · Площадки останутся прежними.</p><label>Сектор<select id="dest">'+sectorOptions(org)+'</select></label><button type="button" id="addSectorHere">＋ Новый сектор</button>'
 }
 if(mode==='merge')fields='<label>Какая организация останется<select id="dest">'+real.map(s=>'<option value="'+s.id+'">'+esc(s.org)+'</option>').join('')+'</select></label><p>Какие организации присоединить полностью</p><div id="sources"></div><p>Все площадки сохранятся. При совпадении названий программа добавит номер.</p>';
 if(mode==='split')fields+='<label>Название организации<input id="toOrg" required maxlength="60"></label><label>Название площадки<input id="toPlace" required maxlength="60"></label>';
 if(mode==='move')fields+='<label>Куда перенести<select id="dest">'+sites.filter(s=>s.org!=='Без организации').map(s=>'<option value="'+s.id+'">'+esc(groups[s.id])+'</option>').join('')+'</select></label>';
 if(mode==='detach')fields+='<p>ПК перейдут в группу «Без организации». Карточки, ФИО и привязки сохранятся.</p>';
 show(names[mode],'<form id="planForm">'+fields+'<div class="line"><button id="backTree" type="button">← К дереву</button><button class="primary" id="previewPlan">Предпросмотр →</button></div></form>');
 $('backTree').onclick=directoryPanel;
 if(mode==='assign')$('addSectorHere').onclick=()=>sectorEditor(sites.find(s=>s.org===siteFor(rows.find(r=>treePick.has(r.id)).site).org).id);
 if(mode==='merge'){
  $('dest').onchange=()=>{
   $('sources').innerHTML=real.filter(s=>s.id!==+$('dest').value).map(s=>'<label class="inlineCheck"><input type="checkbox" value="'+s.id+'">'+esc(s.org)+'</label>').join('')
  };
  $('dest').onchange()
 }
 $('planForm').onsubmit=async e=>{
  e.preventDefault();
  const ids=mode==='merge'?[...$('sources').querySelectorAll('input:checked')].map(b=>+b.value):[...treePick];
  const req={mode,revision:rev,ids,dest:$('dest')?+$('dest').value:null,org:$('toOrg')?.value,place:$('toPlace')?.value};
  try{
   const plan=await api('regroup',req);
   if(!$('planForm'))return;
   const moved=new Set(plan.ids);
   show('Проверка изменений','<div id="planView"><h3>'+esc(plan.title)+'</h3><div class="planList">'+plan.changes.map(c=>'<p>'+esc(c)+'</p>').join('')+
   rows.filter(r=>moved.has(r.id)).map(r=>'<div><b>'+esc(r.host)+'</b> · '+esc(groups[r.site])+' · '+esc(sectorName(r))+'<br>'+esc(r.person||r.label||'')+'</div>').join('')+'</div><p>Изменится распределение ПК · '+plan.ids.length+'. Доступ и история сохранятся.</p><div class="line"><button id="backTree">Отмена</button><button class="primary" id="applyPlan">Подтвердить</button></div></div>');
   $('backTree').onclick=directoryPanel;
   $('applyPlan').onclick=async e=>{
    e.currentTarget.disabled=true;
    try{
     await api('regroup',{...req,apply:true});
     treePick.clear();chosen.clear();view='tree';net='';$('search').value='';$('status').value='';
     await load();directoryPanel();notify('Структура обновлена')
    }catch(err){if($('err'))$('err').textContent=err.message}
   }
  }catch(err){if($('err'))$('err').textContent=err.message}
 }
}

function orgEditor(mode,s){
 const titles={create:'Новая организация',rename:'Переименовать организацию',add:'Добавить площадку',edit:'Изменить площадку'};
 show(titles[mode],'<form id="orgForm">'+
  (['create','rename'].includes(mode)?'<label>Название организации<input id="orgName" required maxlength="60"></label>':'<h3>'+esc(s.org)+'</h3>')+
  (mode!=='rename'?'<label>Название площадки<input id="placeName" required maxlength="60" placeholder="Например, Главный офис"></label>':'')+
  '<p>'+(mode==='create'?'Другие площадки можно добавить после сохранения.':'Изменения сохранятся во всех связанных карточках. История и доступ к ПК сохранятся.')+'</p>'+
  '<div class="line"><button type="button" id="orgBack">← Назад</button><button class="primary" id="saveOrg">Сохранить</button></div></form>');
 if(mode==='rename')$('orgName').value=s.org;
 if(mode==='edit')$('placeName').value=s.place;
 $('orgBack').onclick=directoryPanel;
 $('orgForm').onsubmit=async e=>{
  e.preventDefault();
  const btn=$('saveOrg');btn.disabled=true;
  try{
   await api('directory',{mode,id:s?.id,org:$('orgName')?.value,place:$('placeName')?.value});
   await load();
   if($('orgForm')){
    if(mode==='add'||mode==='edit')bySector=false;
    if(!connected)throw Error('Изменения сохранены. Обновите страницу для загрузки списка.');
    directoryPanel();
    notify(mode==='create'?'Организация добавлена':mode==='add'?'Площадка добавлена':'Изменения сохранены');
    if(mode==='create')$('orgList').lastElementChild.scrollIntoView({block:'nearest'})
   }
  }catch(err){if($('orgForm'))$('err').textContent=err.message==='Обновите список'?restartMessage:err.message}finally{btn.disabled=false}
 }
}
