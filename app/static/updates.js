'use strict';
let updatePending=false,changingBuild=false,checkingStatus=false;
function newer(a,b){
 const left=a.split('.').map(Number),right=b.split('.').map(Number);
 for(let i=0;i<3;i++)if(left[i]!==right[i])return left[i]>right[i];
 return false
}
function clientLabel(c,goal,active){
 if(!c.app_version){
  if(c.phase)return [c.phase==='failed'?'failed':c.phase==='sending'?'planned':'wait',c.migration];
  return c.legacySSH?['planned','Можно обновить по SSH']:['failed','Нет ключа SSH. Установите вручную.']
 }
 if(!newer(goal,c.app_version))return ['done','Актуальная версия'];
 if(c.update_state==='rollback')return ['failed','Выполнен откат'];
 if(c.update_state==='failed')return ['failed','Ошибка · повтор при связи'];
 if(c.update_state==='download')return ['planned','Загружает пакет'];
 if(c.update_state==='busy')return ['wait','Ожидает завершения работ'];
 if(Date.now()/1000-c.reported>360)return ['wait','Ждём подключения'];
 return active===goal?['wait','Ждём отчёта']:['planned','Доступно обновление']
}
function drawUpdates(s){
 const fresh=s.latest&&newer(s.latest,s.current),goal=fresh?s.latest:s.current;
 const clients=s.clients.map(c=>({...c,phase:clientLabel(c,goal,s.rollout)}));
 const ready=clients.filter(c=>c.phase[0]==='done').length;
 const first=clients.filter(c=>!c.app_version).length;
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
 const backupLine=s.backups&&s.backups.count?'Резервных копий: '+s.backups.count+' ('+(s.backups.bytes/1048576).toFixed(1)+' МиБ · хранятся последние 5)':'';
 $('updateHistory').textContent=[s.last.failed?'Версия '+s.last.failed+' не запустилась. Сохранена предыдущая версия.':s.last.version?'Установлена v'+s.last.version+' · Копия данных в '+s.last.backup:'',backupLine].filter(Boolean).join(' · ');
 $('updateNumbers').textContent=ready+' из '+clients.length+' обновлено';
 $('clientProgress').max=clients.length||1;$('clientProgress').value=ready;
 const filtered=clients.filter(c=>($('showUpdates').value==='all'||($('showUpdates').value==='todo'&&c.phase[0]!=='done')||c.phase[0]===$('showUpdates').value)&&[c.label,c.host].join(' ').toLowerCase().includes($('findUpdate').value.trim().toLowerCase()));
 $('releaseList').innerHTML=filtered.length?filtered.map(c=>'<div class="releasePC"><div><strong>'+esc(c.label||c.host)+'</strong><small>'+esc(c.host)+'</small></div><b>'+esc(c.app_version?'v'+c.app_version:'—')+'</b><span>'+date(c.reported)+'</span><span class="'+c.phase[0]+'">'+esc(c.phase[1])+'</span></div>').join(''):clients.length?'<p>По этому фильтру компьютеров нет.</p>':'<p>Здесь появятся компьютеры после привязки.</p>';
 $('firstInstall').hidden=!first;
 const count=s.clients.filter(c=>c.legacySSH&&(!c.phase||c.phase==='failed')).length;
 const queued=s.clients.filter(c=>c.phase==='queued').length;
 const move=$('moveLegacy'),cancel=$('cancelLegacy');
 $('queueTitle').textContent=queued?'В очереди по SSH · '+queued:'Клиенты без номера версии';
 $('queueTip').textContent=queued?'Ждём связи. Можно закрыть вкладку, оставив сервер включённым.':count?'Выключенные ПК обновятся после подключения.':'Проверьте состояние в списке ниже.';
 move.hidden=!count;move.disabled=s.busy||updatePending;
 move.textContent='Обновить по SSH · '+count;
 move.onclick=async()=>{
  if(confirm('Поставить в очередь '+count+' ПК для перехода с 1.0.0 на '+s.current+'? После подключения сервер передаст подписанный пакет. Работающие службы клиентов перезапустятся.'))await requestUpdate('migrate-legacy')
 };
 cancel.hidden=!queued;cancel.disabled=updatePending;
 cancel.onclick=async()=>{
  if(confirm('Убрать из очереди все ожидающие ПК? Начатые установки продолжатся.'))await requestUpdate('cancel-legacy')
 };
 button.hidden=!fresh&&!canSend;
 $('findUpdate').oninput=$('showUpdates').onchange=()=>drawUpdates(s);
 button.onclick=async()=>{
  if(!confirm((fresh?'Обновить сервер до v'+goal+' и перезапустить NodeHarbor? Вход в панель потребуется повторить. ':'Передать клиентам v'+goal+'? ')+'Все совместимые привязанные клиенты получат пакет при следующем отчёте.'))return;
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
 '<div class="upAlerts" id="firstInstall" hidden><div><strong id="queueTitle"></strong><div id="queueTip"></div></div><div class="queueBtns"><button id="cancelLegacy" hidden>Отменить ожидание</button><button id="moveLegacy" hidden></button></div></div>'+
 '<div class="upCard"><div class="upRow"><h2>Компьютеры</h2><b id="updateNumbers"></b></div><progress id="clientProgress" value="0" max="1"></progress>'+
 '<div class="upRow upFilter"><input id="findUpdate" type="search" placeholder="Найти по имени или адресу" aria-label="Поиск компьютера"><select id="showUpdates" aria-label="Статус обновления"><option value="all">Все компьютеры</option><option value="todo">Ещё не обновлены</option><option value="wait">Ожидают</option><option value="failed">Требуют внимания</option><option value="done">Обновлены</option></select></div>'+
 '<div class="releasePC upHeader"><span>Компьютер</span><span>Версия</span><span>Последний отчёт</span><span>Что происходит</span></div><div id="releaseList"></div></div>';
 $('checkRelease').onclick=()=>requestUpdate('update-check');
 refreshUpdates()
};
setInterval(()=>{if(view==='updates'&&!document.hidden)refreshUpdates()},2000);
setInterval(()=>{if(view!=='updates'&&!document.hidden)refreshUpdates()},60000);
