'use strict';
let machine=null;
function updateHealth(report){
 machine=report;
 const count=report.checks.filter(t=>!t.ok&&t.area!=='Дополнительно').length;
 $('health').textContent=count?'! '+count:'✓';
 $('health').classList.toggle('attn',!!count);
 $('thisPC').title=count?'Проверок с замечаниями: '+count:'Проверка пройдена'
}
function saveFile(name,obj){
 const url=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'}));
 const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),5000)
}
async function inspectPC(op='diagnose',existingReport=null){
 const existing=rows.find(r=>r.is_local);
 const site=$('pcSite')?.value??existing?.site??(defaultSite());
 const label=$('pcLabel')?.value??existing?.label;
 const unit=$('localSector')?.value??existing?.sector??0;
 const room=$('pcRoom')?.value??existing?.room??'';
 const person=$('pcPerson')?.value??existing?.person??'';
 const shortcut=$('shortcut')?.checked===true;
 if(!modal.open)show('Этот компьютер','<p>Проверяем установку и пробуем собрать данные…</p>');
 if($('again')){$('again').disabled=true;$('again').textContent='Проверяем…';$('repair').disabled=true}
 try{
  const report=existingReport||await api(op,{shortcut});updateHealth(report);
  if(!modal.open||$('form')||$('check'))return;
  const {info,hostname,checks,ready}=report;
  const parts=[...new Set(checks.map(c=>c.area))].map(area=>'<h3>'+area+'</h3>'+checks.filter(t=>t.area===area).map(t=>
   '<div class="test"><span class="'+(t.ok?'up':'error')+'">'+(t.ok?'✓':'!')+'</span><div><b>'+esc(t.name)+'</b><p>'+esc(t.detail)+'</p></div></div>').join('')).join('');
  show('Этот компьютер','<div id="setup"><div class="profile"><div class="machine"><small>LINUX · '+(existing?'В РЕЕСТРЕ':'НОВОЕ УСТРОЙСТВО')+'</small><b>'+esc(hostname)+'</b><p>'+esc(info.distro||'Сведения недоступны')+' · '+esc(info.arch||'')+'</p><p>'+esc(info.ram||'—')+' ГиБ ОЗУ · '+esc(info.cores||'—')+' CPU · '+esc(info.disk||'—')+' ГиБ на /</p></div>'+
  '<label>Организация · Площадка<select id="pcSite">'+groups.map((g,i)=>'<option value="'+i+'">'+esc(g)+'</option>').join('')+'</select></label>'+
  '<label>Сектор<select id="localSector"></select></label><label>ФИО ответственного<input id="pcPerson" maxlength="160" autocomplete="off"></label><label>Кабинет<input id="pcRoom" maxlength="40"></label><label>Описание<input id="pcLabel" maxlength="80"></label>'+
  '<button class="primary wide" id="register" '+(ready?'':'disabled')+'>'+(existing?'Обновить этот ПК':'Добавить в местный реестр')+'</button>'+
  '<p>Учёт и сбор работают без SSH. Для терминала нужен подтверждённый вход на 127.0.0.1.</p>'+
  '<div class="transfer"><h3>Перенос между компьютерами</h3><p>Создайте файл на этом ПК и откройте его в «NodeHarbor» на рабочем месте администратора.</p>'+
  '<button id="exportPC">Создать файл</button><button id="importPC">Открыть файл</button><input id="cardInput" type="file" accept=".json" hidden></div>'+
  '<div class="transfer"><h3>Настройка программы</h3><label class="checkline"><input type="checkbox" id="shortcut">Ярлык в меню приложений</label><button id="fixAll" class="primary wide">Исправить всё</button><p>Сначала покажем список изменений для этого ПК.</p><button id="repair">Только права и ярлык</button></div></div>'+
  '<div class="tests"><div id="fixPanel" hidden></div><div id="testList"><div class="intro '+(ready?'up':'error')+'">'+(ready?'Локальный учёт готов':'Требуется исправление')+' · '+checks.filter(t=>t.ok).length+' из '+checks.length+' проверок</div>'+parts+
  '<div class="foot"><button id="again">Самодиагностика</button><button id="report">Скачать отчёт</button></div><p>Проверено '+date(report.at)+'. Связь через ViPNet проверяйте с рабочего места администратора.</p></div></div></div>');
  if(roleName==='client'){
   for(const el of document.querySelectorAll('#setup .profile>label,#register,#register+p,#setup .profile>.transfer:first-of-type'))el.hidden=true;
   $('importPC').closest('.transfer').hidden=true;
   $('setup').querySelector('.machine small').textContent='LINUX · КЛИЕНТ'
  }
  $('pcRoom').value=room;$('pcPerson').value=person;$('pcSite').value=site;bindSector('pcSite','localSector',unit);$('pcLabel').value=label??hostname.slice(0,80);
  $('shortcut').checked=report.shortcut||shortcut;$('shortcut').disabled=report.shortcut;
  $('again').onclick=()=>inspectPC();
  $('repair').onclick=()=>inspectPC('configure');
  $('fixAll').onclick=previewRepair;
  $('report').onclick=()=>saveFile('orbit-diagnostics.json',report);
  $('register').onclick=async()=>{
   $('register').disabled=true;
   try{
    await api('onboard',{room:$('pcRoom').value.trim(),sector:+$('localSector').value,person:$('pcPerson').value.trim(),site:+$('pcSite').value,label:$('pcLabel').value.trim()});
    modal.close();await load();change(-1);notify('Этот компьютер учтён. Сведения обновлены.')
   }catch(e){$('err').textContent=e.message;$('register').disabled=false}
  };
  $('exportPC').onclick=()=>{
   const card={format:'orbit-pc-1',group:groups[+$('pcSite').value],host:hostname,site:+$('pcSite').value,label:$('pcLabel').value.trim()};
   saveFile('orbit-pc.json',card)
  };
  $('importPC').onclick=()=>$('cardInput').click();
  $('cardInput').onchange=async e=>{
   const f=e.target.files[0];if(!f)return;
   try{
    if(f.size>4096)return importPanel(false,f);
    const card=JSON.parse(await f.text());
    if(card?.format==='orbit-pc-2')return importPanel(false,f);
    if(!card||card.format!=='orbit-pc-1'||typeof card.host!=='string'||card.host.length>253||
       typeof card.label!=='string'||card.label.length>80||!Number.isInteger(card.site))throw Error();
    if(card.group)card.site=groups.indexOf(card.group);
    if(!groups[card.site]){ $('err').textContent='Создайте соответствующую организацию и площадку в реестре.';return }
    editor();$('group').value=card.site;$('group').onchange();$('host').value=card.host;$('label').value=card.label;
    $('form').querySelector('p').textContent='Сверьте адрес с разрешённым именем или SSH-псевдонимом на этом ПК. После добавления начнётся опрос через SSH. Локальные адреса не подходят для переноса.';
    $('form').querySelector('button').textContent='Подтвердить и добавить';
    $('form').addEventListener('submit',ev=>{
     if(/^(localhost([.]|$)|127[.]|0[.])/i.test($('host').value.trim())){
      ev.preventDefault();ev.stopImmediatePropagation();$('err').textContent='Укажите адрес удалённого компьютера.'
     }
    },true)
   }catch(e){$('err').textContent='Нужен файл компьютера orbit-pc.json, созданный в «NodeHarbor».'}
  }
 }catch(e){if($('err'))$('err').textContent=e.message;if($('again')){$('again').disabled=false;$('again').textContent='Повторить';$('repair').disabled=false}}
}
$('thisPC').onclick=()=>{if(!modal.open)modal.replaceChildren();inspectPC()};
function checkHealth(){return api('diagnose').then(updateHealth).catch(()=>{$('health').textContent='!';$('thisPC').title='Повторите самодиагностику'});}

function fixItems(items){
 return '<ul>'+items.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>'
}
function fixView(content){
 const panel=$('fixPanel');
 if(!panel)return;
 $('testList').hidden=!!content;panel.hidden=!content;panel.innerHTML=content;
 for(const el of document.querySelectorAll('#setup .profile button, #setup .profile input, #setup .profile select')){
  if(content){
   if(!el.hasAttribute('data-was'))el.dataset.was=el.disabled?'yes':'no';
   el.disabled=true
  }else if(el.hasAttribute('data-was')){
   el.disabled=el.dataset.was==='yes';delete el.dataset.was
  }
 }
 if(content)panel.scrollIntoView({block:'nearest'})
}
async function previewRepair(){
 const panel=$('fixPanel');
 $('err').textContent='';
 fixView('<p>Сверяем список пакетов и состояние SSH…</p>');
 try{
  const plan=await api('repair-plan',{shortcut:$('shortcut').checked});
  if(!modal.open||panel!==$('fixPanel'))return;
  const actions=plan.steps.length;
  fixView('<div class="intro '+(actions?'local':plan.issues.length?'error':'up')+'">'+
   (actions?'План исправлений · '+actions:plan.issues.length?'Автоматических действий нет':'Всё для работы уже настроено')+'</div>'+
   '<h3>'+esc(machine.hostname)+' · '+esc(plan.system||'Linux')+'</h3>'+
   (actions?fixItems(plan.steps):'')+
   (plan.ssh?'<div class="warn">SSH может начать принимать подключения сразу при установке. Действуют настройки ОС. Проверьте, что доступ ограничен разрешённой сетью.</div>':'')+
   (plan.issues.length?'<h3>Требует внимания</h3>'+fixItems(plan.issues):'')+
   (actions?'<p>Системные действия подтверждаются через Linux. Пароль в браузере не нужен. При отказе уже выполненные изменения сохранятся.</p>':'')+
   '<p>Настройки ViPNet, межсетевого экрана и ключи доступа пользователей остаются без изменений.</p>'+
   '<div class="foot">'+(actions?'<button class="primary" id="applyFix">Применить изменения</button>':'')+
   '<button id="backFix">'+(actions?'Отмена':'К проверкам')+'</button></div>');
  $('backFix').onclick=()=>fixView('');
  if(actions)$('applyFix').onclick=()=>applyRepair(plan.ticket)
 }catch(e){if(panel===$('fixPanel')){fixView('');$('err').textContent=e.message}}
}
async function applyRepair(ticket){
 const prevent=e=>e.preventDefault();
 modal.addEventListener('cancel',prevent);$('close').disabled=true;
 fixView('<div class="intro local">Идёт настройка</div><progress></progress><h3 id="repairStage">Проверяем план…</h3><p>Если Linux запросит подтверждение, используйте системное окно. Дождитесь окончания установки, не закрывая «NodeHarbor».</p>');
 const watch=setInterval(async()=>{
  try{const state=await api('repair-status');if($('repairStage')&&state.busy)$('repairStage').textContent=state.step}catch{}
 },1100);
 try{
  const result=await api('repair-apply',{ticket});
  await inspectPC('diagnose',result.report);
  const attention=result.failure||result.pending.length||result.report.checks.some(c=>!c.ok);
  fixView('<div class="intro '+(attention?'error':'up')+'">'+(attention?'Остались замечания':'Исправления применены')+'</div>'+
   '<h3>Выполнено · '+result.done.length+'</h3>'+fixItems(result.done)+
   (result.failure?'<div class="warn">'+esc(result.failure)+'</div>':'')+
   (result.pending.length?'<h3>Осталось проверить</h3>'+fixItems(result.pending):'')+
   '<p>Повторная диагностика завершена. Для проверки входа с компьютера администратора используйте «Проверить SSH и сбор» в карточке ПК.</p><button id="backFix">Результаты диагностики</button>');
  $('backFix').onclick=()=>fixView('');
  if(unlocked)await load()
 }catch(e){
  if($('fixPanel'))fixView('');
  if($('err'))$('err').textContent=e.message+' Повторите самодиагностику перед новой попыткой.'
 }finally{
  clearInterval(watch);modal.removeEventListener('cancel',prevent);if($('close'))$('close').disabled=false
 }
}
