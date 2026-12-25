'use strict';
let updatePending=false,changingBuild=false,checkingStatus=false;
function newer(a,b){
 const left=a.split('.').map(Number),right=b.split('.').map(Number);
 for(let i=0;i<3;i++)if(left[i]!==right[i])return left[i]>right[i];
 return false
}
function clientLabel(c,goal,active){
 if(!c.app_version)return ['legacy',c.migration||(c.legacySSH?'Доступен переход по SSH':'Нужна ручная установка')];
 if(!newer(goal,c.app_version))return ['done','Актуальная версия'];
 if(c.update_state==='rollback')return ['failed','Выполнен откат'];
 if(c.update_state==='failed')return ['failed','Ошибка · повтор при связи'];
 if(c.update_state==='busy')return ['wait','Ожидает завершения работ'];
 if(Date.now()/1000-c.reported>360)return ['wait','Ждём подключения'];
 return active===goal?['wait','Ждём отчёта']:['planned','Доступно обновление']
}
function drawUpdates(s){
 const fresh=s.latest&&newer(s.latest,s.current),goal=fresh?s.latest:s.current;
 const clients=s.clients.map(c=>({...c,phase:clientLabel(c,goal,s.rollout)}));
 const ready=clients.filter(c=>c.phase[0]==='done').length;
 const first=clients.filter(c=>c.phase[0]==='legacy').length;
 const canSend=s.latest===s.current&&clients.length>ready+first;
 const button=$('updateAll');
 button.disabled=s.busy||s.blocked||(!fresh&&!canSend)||!!s.issue||updatePending;
 button.textContent=fresh?'Обновить сервер и клиентов':'Обновить клиентов';
 $('checkRelease').disabled=s.busy||updatePending;
 $('versionHere').textContent='v'+s.current;
 $('versionThere').textContent=s.latest?'v'+s.latest:'—';
 $('releaseTime').textContent=s.checked?'Проверено '+date(s.checked):'Нет данных';
 $('updateBadge').textContent=s.busy?'В работе…':s.issue?'Ошибка проверки':fresh?'Есть обновление':s.latest?'Сервер обновлён':'Нет данных';
 $('updateBadge').className=fresh?'planned':s.issue?'failed':'done';
 $('updateSummary').textContent=s.issue||(s.blocked?'Завершите встроенные SSH-сеансы и исправления перед обновлением.':s.busy?s.message:s.rollout?'Сервер раздаёт v'+s.rollout+' при получении отчётов.':'Проверка GitHub каждые 6 часов. Установка только по вашей команде.');
 $('updateHistory').textContent=s.last.failed?'Версия '+s.last.failed+' не запустилась. Сохранена предыдущая версия.':s.last.version?'Установлена v'+s.last.version+' · Копия данных в '+s.last.backup:'';
 $('updateNumbers').textContent=ready+' из '+clients.length+' на целевой версии';
 $('clientProgress').max=clients.length||1;$('clientProgress').value=ready;
 $('releaseList').innerHTML=clients.length?clients.map(c=>'<div class="releasePC"><div><strong>'+esc(c.label||c.host)+'</strong><small>'+esc(c.host)+'</small></div><b>'+esc(c.app_version?'v'+c.app_version:'—')+'</b><span>'+date(c.reported)+'</span><span class="'+c.phase[0]+'">'+esc(c.phase[1])+'</span></div>').join(''):'<p>Появятся компьютеры, привязанные через HTTPS.</p>';
 $('firstInstall').hidden=!first;
 const count=clients.filter(c=>c.legacySSH).length,move=$('moveLegacy');
 move.disabled=s.busy||s.blocked||updatePending||!count;
 move.textContent='Обновить 1.0.0 по SSH · '+count;
 move.onclick=async()=>{
  if(confirm('Передать подписанную версию '+s.current+' на все доступные для перехода ПК ('+count+')? Орбита проверит привязку и установку 1.0.0, сохранит копию данных и перезапустит работающие службы клиентов.'))await requestUpdate('migrate-legacy')
 };
 button.onclick=async()=>{
  if(!confirm((fresh?'Обновить сервер до v'+goal+' и перезапустить Орбиту? Вход в панель потребуется повторить. ':'Передать клиентам v'+goal+'? ')+'Все совместимые привязанные клиенты получат пакет при следующем отчёте.'))return;
  await requestUpdate('update-all',{version:goal})
 }
}
async function requestUpdate(op,args={}){
 updatePending=true;
 $('moveLegacy').disabled=$('updateAll').disabled=$('checkRelease').disabled=true;
 try{await api(op,args)}catch(e){notify(e.message)}
 finally{updatePending=false;refreshUpdates()}
}
async function refreshUpdates(){
 if(delegated||!unlocked||checkingStatus)return;
 checkingStatus=true;
 try{
  const s=await api('update-status');
  $('releaseDot').hidden=!(s.latest&&newer(s.latest,s.current));
  if(view==='updates'&&$('updateAll'))drawUpdates(s);
  if(s.busy&&s.message.startsWith('Перезапуск'))changingBuild=true
 }catch(e){if(view==='updates'&&$('updateSummary'))$('updateSummary').textContent=changingBuild?'Сервер перезапускается. Войдите в новой вкладке.':'Нет связи с сервером. После обновления войдите в новой вкладке.'}
 finally{checkingStatus=false}
}
$('updates').onclick=()=>{
 change('updates');
 $('updatePage').innerHTML='<div class="upHero"><div><div class="upTitle">ГЛАВНЫЙ СЕРВЕР</div><h2 id="versionHere">—</h2><span id="updateBadge"></span></div><div><div class="upTitle">РЕЛИЗ GITHUB</div><h2 id="versionThere">—</h2><span id="releaseTime"></span></div><div class="upButtons"><button id="updateAll" disabled>Обновить сервер и клиентов</button><button id="checkRelease">Проверить сейчас</button></div></div>'+
 '<div class="upAlerts"><div><strong id="updateSummary" role="status">Получаем данные…</strong><div id="updateHistory"></div></div><button data-guide="17">Как это работает</button></div>'+
 '<div class="upAlerts" id="firstInstall" hidden><div><strong>Переход с 1.0.0</strong><div>ПК без номера версии проверим по SSH. Без привязанного ключа потребуется ручная установка.</div></div><button id="moveLegacy" disabled>Обновить 1.0.0 по SSH</button></div><div class="upCard"><div class="upRow"><h2>Привязанные компьютеры</h2><b id="updateNumbers"></b></div><progress id="clientProgress" value="0" max="1"></progress><div class="releasePC upHeader"><span>Компьютер</span><span>Версия</span><span>Последний отчёт</span><span>Состояние</span></div><div id="releaseList"></div>'+
 '</div>'+
 '<div class="upNote"><strong>Подпись пакета и резервная копия</strong><p>Сначала обновится сервер. Затем клиенты получат пакет от него по HTTPS, даже если у них нет доступа к GitHub. Каждая машина проверит подпись и сохранит копию своих данных перед перезапуском.</p></div>';
 $('checkRelease').onclick=()=>requestUpdate('update-check');
 refreshUpdates()
};
setInterval(()=>{if(view==='updates'&&!document.hidden)refreshUpdates()},2000);
setInterval(()=>{if(view!=='updates'&&!document.hidden)refreshUpdates()},60000);
