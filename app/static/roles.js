'use strict';
let lastTouch=Date.now(),clientTimer,roleName='new';
function gate(title,body,back){
 $('gateBox').innerHTML='<div class="word"><i>◎</i> NodeHarbor</div><h1>'+esc(title)+'</h1>'+body+'<p id="gateErr" role="alert"></p><div class="gateFoot"><span>Linux · Локальная панель</span>'+(back?'<button id="gateBack">← Назад</button>':'')+'<button data-guide="14">Инструкция</button></div>';
 if(back)$('gateBack').onclick=back
}
function protect(id,fn){
 const b=$(id);
 b.onclick=async()=>{
  if(b.disabled)return;
  b.disabled=true;
  const output=modal.open?$('err'):$('gateErr');if(output)output.textContent='';
  try{await fn()}catch(e){if(output)output.textContent=e.message;else notify(e.message)}
  finally{b.disabled=false}
 }
}
function chooser(){
 gate('Как будет работать этот компьютер?',
 '<p>Выберите роль для текущего пользователя Linux. Для двух площадок достаточно одного главного сервера.</p>'+
 '<button class="roleChoice" id="asServer"><i>'+icon(2)+'</i><div><b>Главный сервер</b><span>Общий реестр, приём отчётов, управление по SSH и вход администратора.</span></div><em>›</em></button>'+
 '<button class="roleChoice" id="asClient"><i>'+icon(0)+'</i><div><b>Клиент</b><span>Передаёт сведения об этом ПК на главный сервер по защищённому соединению.</span></div><em>›</em></button>');
 $('asServer').onclick=createAccount;
 $('asClient').onclick=()=>pair(chooser)
}
function createAccount(){
 gate('Администратор сервера','<p>Для входа нужны пароль и шестизначный код из приложения. На следующем шаге отсканируйте QR-код для настройки 2FA.</p>'+
 '<label>Логин<input id="loginName" autocomplete="username" maxlength="48"></label><label>Пароль · от 12 символов<input id="pw" autocomplete="new-password" type="password" maxlength="256"></label><label>Повторите пароль<input id="repeat" autocomplete="new-password" type="password" maxlength="256"></label><button class="primary" id="enroll">Настроить 2FA →</button>',chooser);
 protect('enroll',async()=>{
  const password=$('pw').value;
  if(!$('loginName').value.trim())throw Error('Введите логин.');
  if(password.length<12)throw Error('Введите пароль длиной от 12 символов.');
  if(password!==$('repeat').value)throw Error('Пароли не совпадают.');
  const result=await api('enroll',{login:$('loginName').value.trim()});
  otpSetup(result,password,false)
 })
}
function drawQR(matrix){
 const canvas=$('qr'),size=matrix.length;canvas.width=canvas.height=(size+8)*5;
 const ctx=canvas.getContext('2d');ctx.fillStyle='white';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='black';
 matrix.forEach((row,y)=>[...row].forEach((n,x)=>{if(n==='1')ctx.fillRect((x+4)*5,(y+4)*5,5,5)}));
}
function backupRow(value){
 return '<div class="backupRow"><code id="newBackup">'+esc(value)+'</code><button id="copyBackup" type="button">Скопировать</button></div><div id="copyStatus" role="status"></div>'
}
function bindBackupCopy(){
 const button=$('copyBackup'),code=$('newBackup'),status=$('copyStatus');
 button.onclick=async()=>{
  try{
   await navigator.clipboard.writeText(code.textContent);
   status.textContent='Скопировано. Вставьте код в защищённое хранилище и сохраните его.'
  }catch{
   if(!code.isConnected)return;
   const selection=window.getSelection();
   selection.removeAllRanges();selection.selectAllChildren(code);
   status.textContent='Браузер запретил копирование. Код выделен, нажмите Ctrl+C.'
  }
 }
}
function otpSetup(data,password,rotate){
 gate('Настройка 2FA','<div class="qrBox"><canvas id="qr" aria-label="QR-код для аутентификатора"></canvas><div><p>1. Отсканируйте QR-код в приложении для одноразовых кодов или добавьте ключ вручную.</p><code>'+esc(data.secret)+'</code></div></div>'+
 '<p>2. Сохраните резервный код отдельно от пароля. Он однократно заменяет код приложения. Не пересылайте эту страницу.</p>'+backupRow(data.recovery)+
 '<label class="inlineCheck"><input type="checkbox" id="saved">Я сохранил резервный код</label><label>3. Код из приложения<input id="code" class="oneTime" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label>'+
 '<button class="primary" id="verify">'+(rotate?'Заменить 2FA':'Создать сервер и войти')+'</button>',rotate?()=>location.reload():createAccount);
 drawQR(data.matrix);bindBackupCopy();
 protect('verify',async()=>{
  if(!$('saved').checked)throw Error('Сохраните резервный код перед продолжением.');
  const result=await api(rotate?'rotate-finish':'create-server',{password,code:$('code').value});
  await unlock(result);
  if(!rotate)manage()
 })
}
async function unlock(result={}){
 if(result.session){panelSession=result.session;sessionStorage.setItem('orbitSession',panelSession)}
 unlocked=true;roleName='server';lastTouch=Date.now();
 $('gateBox').replaceChildren();document.body.classList.remove('locked');
 await load();if(!delegated){checkHealth();refreshUpdates()}
 if(result.recovered){notify('Резервный код использован. Настройте 2FA заново.');manage()}
}
let loginClock;
function loginPage(recovery=false,keepName=''){
 clearInterval(loginClock);
 gate('Вход администратора','<p>Главный сервер · '+(recovery?'резервный вход':'пароль и одноразовый код')+'</p>'+
 '<form id="loginForm"><label>Логин<input id="loginName" autocomplete="username"></label><label>Пароль<input id="pw" type="password" maxlength="256" autocomplete="current-password"></label>'+
 '<label class="inlineCheck"><input id="reveal" type="checkbox">Показать пароль</label><label>'+(recovery?'Резервный код<input id="code" maxlength="64" autocomplete="off">':'Код 2FA из приложения<input id="code" inputmode="numeric" class="oneTime" maxlength="24" autocomplete="one-time-code">')+'</label>'+
 '<div id="clockHint"><span id="serverTime"></span><span id="stepTime"></span></div>'+
 '<p id="entryTip">'+(recovery?'Нужны пароль и сохранённый при настройке 32-значный резервный код. Он действует один раз.':'Сверьте время с телефоном. Код отправится автоматически после шестой цифры.')+'</p>'+
 '<button type="button" class="primary" id="signin">Войти</button></form><div class="recoveryActions"><button id="useBackup">'+(recovery?'Войти с приложением':'Использовать резервный код')+'</button><button id="recover2FA">Восстановить 2FA</button></div>');
 const input=$('code'),button=$('signin'),name=$('loginName'),pw=$('pw');
 name.value=keepName;
 $('reveal').onchange=()=>{pw.type=$('reveal').checked?'text':'password'};
 $('useBackup').onclick=()=>loginPage(!recovery,name.value);
 $('recover2FA').onclick=()=>{if(!working)recoverPage(name.value.trim())};
 $('loginForm').onsubmit=e=>{e.preventDefault();button.click()};
 let offset=0,blocked=0,working=false,ready=false;
 function clock(){
  if(!button.isConnected){clearInterval(loginClock);return}
  const now=Math.floor((Date.now()+offset)/1000);
  $('serverTime').textContent='Время сервера · '+new Date(now*1000).toLocaleString('ru-RU');
  $('stepTime').textContent=recovery?'':'Смена кода через '+(30-now%30)+' с';
  button.disabled=working||blocked>now;
  button.textContent=blocked>now?'Повторить через '+(blocked-now)+' с':working?'Проверяем…':'Войти'
 }
 async function sync(){
  try{
   const r=await api('role');
   if(!button.isConnected)return;
   if(r.serverTime){offset=r.serverTime*1000-Date.now();blocked=r.retryAfter+r.serverTime;ready=true;clock()}
  }catch{}
 }
 sync();loginClock=setInterval(()=>{if(!button.isConnected)clearInterval(loginClock);else if(ready)clock()},500);
 button.onclick=async()=>{
  if(working||button.disabled)return;
  const code=input.value.replace(/\s/g,'');
  const error=$('gateErr');
  if(!name.value.trim()||!pw.value){error.textContent='Введите логин и пароль.';return}
  if(recovery?!/^[a-f0-9]{32}$/i.test(code):!/^\d{6}$/.test(code)){
   error.textContent=recovery?'Введите все 32 символа резервного кода.':'Введите шесть цифр из приложения. Пустое поле не отправлено.';
   input.focus();return
  }
  working=true;button.disabled=true;error.textContent='';input.readOnly=true;$('useBackup').disabled=true;
  pw.type='password';$('reveal').checked=false;
  try{
   const result=await api('login',{login:name.value.trim(),password:pw.value,code:recovery?code.toLowerCase():code});
   clearInterval(loginClock);await unlock(result)
  }catch(e){
   input.value='';error.textContent=e.message;await sync()
  }finally{
   working=false;
   if(button.isConnected){input.readOnly=false;$('useBackup').disabled=false;clock();input.focus()}
  }
 };
 input.oninput=()=>{
  const text=input.value.replace(/\s/g,'');
  if(input.value!==text)input.value=text;
  if(!recovery&&/^\d{6}$/.test(text)&&pw.value&&name.value.trim())button.click()
 }
}
function recoverPage(login){
 clearInterval(loginClock);
 gate('Восстановить 2FA','<p class="recoveryStep">Шаг 1 из 2 · Подтверждение владельца</p>'+
  '<p>Введите данные владельца NodeHarbor. Затем подтвердите права администратора в отдельном системном окне Linux.</p>'+
  '<form id="restoreForm"><label>Логин NodeHarbor<input id="restoreName" autocomplete="username" maxlength="48" required></label>'+
  '<label>Пароль NodeHarbor<input type="password" id="restorePassword" autocomplete="current-password" maxlength="256" required></label>'+
  '<div class="restoreTip">Пароль Linux вводите только в системном окне. Отменить проверку можно в этом же окне.</div>'+
  '<button class="primary" id="authorizeRecovery">Подтвердить в Linux →</button></form>'+
  '<p id="recoveryStatus" role="status">Компьютеры и настройки сохранятся. Прежняя 2FA действует до подтверждения новой.</p>',()=>loginPage(false,$('restoreName').value));
 const name=$('restoreName'),pw=$('restorePassword'),btn=$('authorizeRecovery'),back=$('gateBack');
 name.value=login;(login?pw:name).focus();
 $('restoreForm').onsubmit=async e=>{
  e.preventDefault();if(btn.disabled)return;
  const account=name.value.trim(),status=$('recoveryStatus');
  $('gateErr').textContent='';
  btn.disabled=back.disabled=name.disabled=pw.disabled=true;
  btn.textContent='Ожидаем подтверждения Linux…';
  status.textContent='Проверьте системное окно на главном сервере. На подтверждение есть две минуты.';
  try{
   const request=api('recover-start',{login:account,password:pw.value});
   pw.value='';
   const result=await request;
   if(btn.isConnected)confirmRecovery(result,account)
  }catch(err){
   if(!btn.isConnected)return;
   btn.disabled=back.disabled=name.disabled=pw.disabled=false;
   btn.textContent='Подтвердить в Linux →';status.textContent='';$('gateErr').textContent=err.message;pw.focus()
  }
 }
}
function confirmRecovery(data,account){
 let busy=false;
 const deadline=Date.now()+600000;
 async function cancel(){
  if(busy)return;
  busy=true;clearInterval(timer);
  loginPage(false,account);
  try{await api('recover-cancel',{nonce:data.nonce})}catch{}
 }
 gate('Новая 2FA','<p class="recoveryStep">Шаг 2 из 2 · <span id="remaining">10:00</span></p>'+
  '<div class="qrBox"><canvas id="qr" aria-label="Новый QR-код"></canvas><div><p>Добавьте новую запись NodeHarbor в приложение. Сканируйте QR-код или используйте ключ вручную.</p><code id="newSecret">'+esc(data.secret)+'</code></div></div>'+
  '<p>Сохраните весь новый резервный код отдельно от пароля. Он показывается один раз.</p>'+backupRow(data.recovery)+
  '<form id="confirmRecovery"><label class="inlineCheck"><input id="saved" type="checkbox" required>Я сохранил резервный код</label>'+
  '<label>6 цифр из новой записи приложения<input id="newOTP" autocomplete="one-time-code" inputmode="numeric" class="oneTime" maxlength="6" required pattern="[0-9]{6}"></label>'+
  '<button id="finishRecovery" class="primary">Заменить 2FA и войти</button></form>',cancel);
 $('gateBack').textContent='Отменить восстановление';
 drawQR(data.matrix);bindBackupCopy();
 const submit=$('finishRecovery'),back=$('gateBack');
 const timer=setInterval(()=>{
  if(!submit.isConnected){clearInterval(timer);return}
  const left=Math.max(0,Math.ceil((deadline-Date.now())/1000));
  $('remaining').textContent=Math.floor(left/60)+':'+String(left%60).padStart(2,'0');
  if(!left&&!busy){cancel();$('gateErr').textContent='Время истекло. Начните восстановление заново.'}
 },500);
 $('confirmRecovery').onsubmit=async e=>{
  e.preventDefault();if(busy)return;
  busy=submit.disabled=back.disabled=true;$('gateErr').textContent='';
  try{
   const result=await api('recover-finish',{nonce:data.nonce,saved:$('saved').checked,code:$('newOTP').value});
   clearInterval(timer);await unlock(result);notify('Новая 2FA подключена. Копия базы сохранена на сервере.')
  }catch(err){
   if(submit.isConnected){
    $('newOTP').value='';$('gateErr').textContent=err.message;
    busy=submit.disabled=back.disabled=false
   }
  }
 }
}

function pair(back){
 clearInterval(clientTimer);
 gate('Подключить клиент','<p>На главном сервере откройте «Сервер и доступ» и создайте приглашение для этой машины. Загрузите полученный файл.</p><label>Приглашение JSON<input type="file" id="inviteFile" accept=".json"></label><div id="pairInfo"></div>',back);
 $('inviteFile').onchange=async e=>{
  const file=e.target.files[0];$('pairInfo').replaceChildren();$('gateErr').textContent='';
  if(!file)return;
  try{
   if(file.size>16000)throw Error('Файл слишком большой.');
   const card=JSON.parse(await file.text());
   const info=await api('read-invite',{card});
   const s=info.offer;
   const ssh=s.admin?'<div class="box"><h3>Управление по SSH</h3><p>Ключ администратора · сверьте по независимому каналу</p><code>'+esc(s.admin)+'</code><p>Ключ этого компьютера</p><code>'+esc(s.node)+'</code><label class="inlineCheck"><input id="allowSSH" type="checkbox">Разрешить администратору с '+esc(card.host)+' выполнять команды с правами '+esc(s.user)+'</label><p>После подтверждения открытый ключ будет добавлен в ~/.ssh/authorized_keys. Без отметки отправляются только отчёты.</p></div>':s.error?'<p>Доступны только отчёты. '+esc(s.error)+'</p>':'';
   $('pairInfo').innerHTML='<div class="gateRow">Сервер <b>'+esc(info.address)+'</b></div><div class="gateRow">Карточка ПК <b>'+esc(info.name)+'</b></div><p>Сверьте отпечаток SHA-256 с администратором по независимому каналу.</p><code>'+esc(info.fingerprint)+'</code><p>Сразу после подключения и затем раз в 5 минут будут передаваться сведения об ОС, оборудовании, сетевых адресах и доступные данные ViPNet.</p>'+ssh+'<label class="inlineCheck"><input id="trust" type="checkbox">Адрес, карточка и отпечаток проверены</label><button id="join" class="primary">Подключить и отправить отчёт</button>';
   if($('allowSSH'))$('allowSSH').onchange=()=>{$('join').textContent=$('allowSSH').checked?'Подключить и разрешить SSH':'Подключить и отправить отчёт'};
   protect('join',async()=>{
    if(!$('trust').checked)throw Error('Сначала проверьте отпечаток сервера.');
    const allowSSH=!!$('allowSSH')?.checked;
    await api('pair-client',{card,fingerprint:info.fingerprint,allowSSH,confirmed:s});clientPage()
   })
  }catch(err){$('gateErr').textContent=err.message}
 }
}
function clientPage(){
 roleName='client';clearInterval(clientTimer);
 gate('Клиент «NodeHarbor»','<div id="clientState"></div><p>По команде владельца клиент устанавливает подписанные обновления NodeHarbor с сервера. Отправка каждые 5 минут, повтор при ошибке через минуту. Пока процесс работает, вкладку можно закрыть.</p><button hidden id="removeSSH">Удалить доступ SSH</button><button id="immediate" class="primary">Отправить сейчас</button><button id="replace">Заменить приглашение</button> <button id="clientCheck">Самодиагностика</button>');
 const refresh=async()=>{
  const r=await api('client-status');
  if(!$('clientState'))return;
  $('removeSSH').hidden=!r.grant;
  $('replace').disabled=!!r.grant;
  $('clientState').innerHTML='<div class="gateRow">NodeHarbor · версия<b>'+esc(r.version)+'</b></div><div class="gateRow">Имя в реестре<b>'+esc(r.name)+'</b></div><div class="gateRow">HTTPS<b>'+esc(r.host)+':'+r.port+'</b></div><div class="gateRow">Последний успех<b>'+date(r.last)+'</b></div><p class="badge '+(r.status==='Отчёт принят сервером'?'up':'unknown')+'">'+esc(r.status)+'</p><details><summary>Отпечаток сертификата</summary><code>'+esc(r.fingerprint)+'</code></details>'+
   (r.grant?'<div class="box"><h3>SSH · '+esc(r.grant.user)+'</h3><p>Доступ с '+esc(r.host)+' · ключ администратора</p><code>'+esc(r.grant.admin)+'</code><p>Ключ этого компьютера</p><code>'+esc(r.grant.node)+'</code><p>Перед заменой приглашения удалите доступ SSH.</p></div>':r.sshError?'<p>Ключ SSH не добавлен. '+esc(r.sshError)+'</p>':'<p>Привязка только для отчётов</p>')
 };
 const update=()=>refresh().catch(e=>{if($('gateErr'))$('gateErr').textContent=e.message});
 update();clientTimer=setInterval(update,4000);
 protect('removeSSH',async()=>{if(confirm('Удалить добавленный NodeHarbor ключ? Отправка отчётов продолжится. Открытые сеансы нужно закрыть отдельно.')){await api('remove-ssh');await refresh()}});
 protect('immediate',async()=>{await api('send-now');await refresh()});
 $('clientCheck').onclick=()=>{modal.replaceChildren();inspectPC()};
 $('replace').onclick=()=>pair(clientPage)
}
async function manage(){
 try{
  const c=await api('account');await load();
  if(view==='admins')viewerPanel(c);
  const candidates=rows.filter(r=>!r.is_local);
  const certIPs=Array.isArray(c.certIPs)?c.certIPs:[];
  const ifaces=Array.isArray(c.interfaces)?c.interfaces:[];
  const ifaceBar=ifaces.length?'<div class="ifaceList"><span class="ifaceLabel">Подключения сервера:</span>'+ifaces.map(x=>'<button type="button" class="ifaceChip'+(x.ip===c.host?' active':'')+'" data-iface="'+esc(x.ip)+'" title="'+esc(x.iface+(x.state?' · '+x.state:''))+'">'+esc(x.iface)+' · '+esc(x.ip)+'</button>').join('')+'</div>':'';
  show('Сервер и доступ','<div id="serverSettings"><div class="box"><h3>Администратор · '+esc(c.login)+'</h3><p>2FA · пароль + код приложения · '+(c.backup?'резервный код доступен':'резервный код использован')+'</p><button id="rotate">Заменить 2FA</button> <button id="passChange">Сменить пароль</button><button id="accessList">Администраторы и IP</button><div id="rotateArea"></div></div>'+
  '<div class="box"><h3>Приём отчётов · HTTPS</h3><p>'+(c.running?'Работает · '+esc(c.host)+':'+c.port:esc(c.notice||'Выключен. Укажите адрес интерфейса главного сервера, доступный клиентам через вашу сеть.'))+'</p>'+
  (c.certExpires?'<p class="'+(c.certDaysLeft!==null&&c.certDaysLeft<=30?'warn':'')+'">Сертификат действует до '+esc(date(c.certExpires))+(c.certDaysLeft!==null?' · осталось '+c.certDaysLeft+' дн.':'')+(c.certDaysLeft!==null&&c.certDaysLeft<=30?' · скоро потребуется перевыпуск':'')+'</p>':'')+
  (certIPs.length?'<p class="ifaceMeta">В сертификате: '+esc(certIPs.join(', '))+'</p>':'')+
  ifaceBar+
  (c.running?'<button id="stopListen">Остановить приём</button>':'<div class="row"><label>IPv4 сервера<input id="listenHost" placeholder="Например, 192.0.2.10"></label><label>Порт<input type="number" id="listenPort"></label></div><p>В новый сертификат добавляются выбранный IP и все текущие подключения сервера. При смене порта или перевыпуске клиентам понадобятся новые приглашения. Правила сети и ViPNet не меняются.</p><button class="primary" id="listen">Включить приём</button>')+
  (c.fingerprint?' <button id="renewCert">Обновить сертификат</button><p>Отпечаток сертификата SHA-256</p><code>'+esc(c.fingerprint)+'</code>':'')+'</div>'+
  '<div class="box"><h3>Привязка клиента</h3>'+(candidates.length?'<select id="device" aria-label="Карточка клиента">'+candidates.map(r=>'<option value="'+r.id+'">'+esc(r.label?r.label+(r.host.startsWith('pending-')?'':' · '+r.host):r.host)+' · '+esc(groups[r.site])+' · '+(r.paired?'привязан':r.invited>Date.now()/1000?'приглашён':'свободен')+'</option>').join('')+'</select><label class="inlineCheck"><input type="checkbox" id="withSSH">Предложить управление по SSH</label><p>При необходимости NodeHarbor создаст ключ Ed25519 без парольной фразы. Пользователь клиента подтверждает доступ при привязке.</p><p id="agentInfo"></p><button class="primary" id="invite">Создать приглашение</button> <button id="revoke">Отозвать</button><p>Одно приглашение для одного ПК. Действует 15 минут. Передайте файл по защищённому каналу и удалите после привязки.</p>':'<p>Сначала создайте запись через «Добавить ПК» в реестре. Укажите его согласованный SSH-адрес.</p>')+'</div>'+
  '<div class="box"><h3>Ключ SSH администратора</h3>'+(c.pub?'<p>Отпечаток SSH администратора</p><code>'+esc(c.adminFP)+'</code><p>Открытый ключ для разрешённых учётных записей</p><code>'+esc(c.pub)+'</code><button id="exportKey">Скачать открытый ключ</button>':'<p>Ключ Ed25519 будет использоваться локальным OpenSSH для управления ПК. Закрытая часть хранится без парольной фразы у текущего пользователя Linux. Защитите его учётную запись и диск.</p><button id="makeKey">Создать и подключить ключ SSH</button>')+'<p>Управление требует разрешённого открытого ключа на целевом ПК и проверенного ключа хоста. Отзыв приглашения не отменяет права SSH.</p></div></div>');
  $('accessList').onclick=()=>viewerPanel(c);
  if(c.running)protect('stopListen',async()=>{await api('listen-stop');manage()});
  else{
   $('listenHost').value=c.host;$('listenPort').value=c.port;
   protect('listen',async()=>{
    const host=$('listenHost').value.trim(),port=Number($('listenPort').value);
    const inCert=certIPs.includes(host);
    let replaceCert=false;
    if(c.fingerprint&&!inCert){
     if(!confirm('IPv4 '+host+' не входит в текущий сертификат ('+(certIPs.join(', ')||'—')+').\n\nПеревыпустить сертификат под новый адрес и все текущие подключения сервера? Прежние файлы сохранятся с .bak. Привязанным клиентам понадобятся новые приглашения.'))return;
     replaceCert=true
    }
    await api('listen',{host,port,replaceCert});manage()
   })
  }
  for(const btn of $('serverSettings').querySelectorAll('[data-iface]')){
   btn.onclick=async()=>{
    const ip=btn.dataset.iface;
    if(!c.running){
     if($('listenHost'))$('listenHost').value=ip;
     for(const b of $('serverSettings').querySelectorAll('[data-iface]'))b.classList.toggle('active',b===btn);
     return
    }
    if(ip===c.host)return;
    const inCert=certIPs.includes(ip);
    const msg=inCert?'Переключить приём HTTPS на '+ip+':'+c.port+'?\nСертификат уже включает этот адрес, перевыпуск не нужен.':'Переключить приём HTTPS на '+ip+':'+c.port+'?\nЭтот IP отсутствует в текущем сертификате — он будет перевыпущен под все текущие подключения (прежние файлы сохранятся с .bak). Привязанным клиентам понадобятся новые приглашения.';
    if(!confirm(msg))return;
    btn.disabled=true;
    try{await api('listen',{host:ip,port:c.port,switch:true,replaceCert:!inCert});manage()}
    catch(e){if($('err'))$('err').textContent=e.message;btn.disabled=false}
   }
  }
  if($('renewCert'))protect('renewCert',async()=>{
   const target=$('listenHost')?.value.trim()||c.host;
   if(confirm('Перевыпустить сертификат HTTPS для '+target+' и всех текущих подключений сервера?\nПрежние файлы сохранятся с расширением .bak. Привязанным клиентам понадобятся новые приглашения из-за закреплённого сертификата.')){
    await api('renew-cert',{host:target});await load();manage()
   }
  });
  if($('makeKey'))protect('makeKey',async()=>{await api('keygen');manage()});
  if($('exportKey'))$('exportKey').onclick=()=>{
   const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([c.pub+'\n'],{type:'text/plain'}));a.download='nodeharbor-admin.pub';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
  };
  if(candidates.length){
   const device=()=>candidates.find(r=>r.id===Number($('device').value));
   $('device').onchange=()=>{
    const r=device();$('invite').disabled=!c.running||r.paired;$('revoke').disabled=!r.paired&&!r.invited;
    $('agentInfo').textContent=r.paired?'Последний отчёт HTTPS · '+date(r.reported)+(r.sshuser?' · SSH запрошен для '+r.sshuser+'. Проверьте SSH и сбор в карточке.':''):c.running?'Новое приглашение заменяет предыдущее.':'Сначала включите приём.'
   };
   $('device').onchange();
   protect('invite',async()=>{const r=device();const card=await api('invite',{id:r.id,ssh:$('withSSH').checked});saveFile('nodeharbor-'+r.host+'.json',card);$('agentInfo').textContent='Приглашение создано до '+date(card.expires)+(card.ssh?' · Отпечаток SSH администратора '+card.ssh:'');$('revoke').disabled=false});
   protect('revoke',async()=>{const r=device();if(confirm('Отозвать привязку HTTPS для '+r.host+'? Для отзыва SSH нажмите «Удалить доступ SSH» на клиенте.')){await api('revoke',{id:r.id});manage()}})
  }
  $('passChange').onclick=()=>{
   $('rotateArea').innerHTML='<label>Текущий пароль<input id="currentpw" type="password"></label><label>Новый пароль<input id="newpw" type="password" maxlength="256"></label><label>Ещё раз<input id="repeat" type="password"></label><button id="savepw">Сохранить</button>';
   protect('savepw',async()=>{
    if($('newpw').value!==$('repeat').value)throw Error('Новые пароли не совпадают.');
    const result=await api('new-password',{current:$('currentpw').value,password:$('newpw').value});
    await unlock(result);modal.close();notify('Пароль изменён')
   })
  };
  $('rotate').onclick=()=>{
   $('rotateArea').innerHTML='<label>Текущий пароль<input id="currentpw" type="password"></label><button id="newFactor">Создать новый QR-код</button>';
   protect('newFactor',async()=>{
    const result=await api('rotate-start',{password:$('currentpw').value});
    modal.close();document.body.classList.add('locked');otpSetup(result,'',true)
   })
  }
 }catch(e){notify(e.message)}
}
$('manage').onclick=manage;
$('signOut').onclick=async()=>{
 try{await api('logout')}finally{sessionStorage.removeItem('orbitSession');location.reload()}
};
for(const name of ['keydown','pointerdown','wheel'])document.addEventListener(name,e=>{
 if(e.isTrusted&&unlocked&&Date.now()-lastTouch>20000){
  lastTouch=Date.now();api('touch').catch(()=>{})
 }
},true);
async function boot(){
 try{
  if(delegated){if(!panelSession)return location.replace('/view');return await unlock()}
  const result=await api('role');
  if(result.role==='new')chooser();
  else if(result.role==='client')clientPage();
  else if(result.authorized)await unlock();
  else loginPage()
 }catch(e){gate('Нет соединения','<p>'+esc(e.message)+'</p>')}
}
boot();

$('admins').onclick=async()=>{
 try{viewerPanel(await api('account'))}catch(e){notify(e.message)}
};
function viewerPanel(c){
 if(modal.open)modal.close();
 change('admins');
 const url='https://'+c.host+':'+c.port+'/view';
 $('adminPage').innerHTML='<div id="viewers"><div class="adminIntro"><div><strong>Удалённый доступ</strong><p>Владелец · '+esc(c.login)+' · управляет правами на главном сервере</p></div><button data-guide="15">Как выдать доступ</button><button id="newViewer" class="primary">＋ Добавить администратора</button></div>'+
 '<div class="adminOptions"><div><b>Только просмотр</b><p>Организации, ФИО, кабинеты и состояние ПК. Без изменений и SSH.</p></div><div><b>Полный доступ</b><p>Карточки и отчёты в разрешённых ветках. Доступ к SSH задаётся отдельно.</p></div></div>'+
 '<div class="userFiles"><button id="importUsers">Импорт пользователей</button><button id="exportUsers">Экспорт пользователей</button><button id="staffFiles">ФИО и кабинеты</button><small>Без паролей, ключей и секретов 2FA</small></div>'+
 (c.viewers.map((v,i)=>'<div class="adminRow"><div><strong>'+esc(v.login)+'</strong><p>'+esc(v.ips.join(', '))+'</p><p>'+(v.scope.sites===null?'Все организации':'Площадок · '+Object.keys(v.scope.sites).length)+(v.role==='full'?'　SSH · '+(v.scope.ssh===null?'все видимые':v.scope.ssh.length+' ПК'):'')+'</p></div><div><b class="badge '+v.role+'">'+(v.role==='full'?'Полный доступ':'Только просмотр')+'</b><p>'+(v.active?'Активирован · 2FA':v.until>Date.now()/1000?'Приглашён до '+date(v.until):v.until?'Приглашение истекло':'Ожидает приглашения')+'</p></div>'+(!v.active&&c.running?'<button data-invite-user="'+i+'">Пригласить</button>':'')+'<button data-ips="'+i+'">Изменить права и IP</button><button class="danger" data-revokeview="'+i+'">Отозвать</button></div>').join('')||'<p class="adminRow">Вы пока никого не приглашали.</p>')+
 '<p>При изменении прав или IP сеанс администратора и его терминалы закроются. Чтобы сбросить пароль или 2FA, отзовите доступ и пригласите человека заново.</p>'+
 (c.running?'<h3>Адрес входа</h3><code>'+esc(url)+'</code><p>Перед входом сверьте отпечаток сертификата HTTPS по независимому каналу.</p><code>'+esc(c.fingerprint)+'</code>':'<p>Чтобы приглашать администраторов, включите приём HTTPS в разделе «Сервер и доступ».</p>')+
 '<p><button id="settingsBack">Сервер и доступ</button></p></div>';
 transferUsers(c);
 $('settingsBack').onclick=manage;
 $('newViewer').disabled=!c.running;
 $('newViewer').onclick=()=>viewerEdit(c);
 for(const btn of document.querySelectorAll('[data-ips]'))btn.onclick=()=>viewerEdit(c,c.viewers[+btn.dataset.ips]);
 for(const btn of document.querySelectorAll('[data-revokeview]'))btn.onclick=async()=>{
  const v=c.viewers[+btn.dataset.revokeview];
  if(!confirm('Отозвать доступ и удалить учётную запись '+v.login+'?'))return;
  try{await api('viewer',{mode:'delete',login:v.login});viewerPanel(await api('account'))}catch(e){notify(e.message)}
 }
}
function viewerEdit(c,v){
 show(v?'Изменить права и IP':'Новый администратор','<form id="viewerForm"><div class="accountFields"><label>Логин<input required maxlength="48" id="vLogin" autocomplete="off"></label><label>Права доступа<select id="vRole"><option value="view">Только просмотр</option><option value="full">Полный доступ</option></select></label><label>Разрешённые IPv4<input required id="vIPs" maxlength="600" placeholder="192.0.2.10, 192.0.2.11"></label></div><p id="roleHint"></p><p>Введите через запятую до 32 точных адресов, которые видит сервер после ViPNet или NAT.</p><div id="accessPicker"></div><button class="primary" id="vSave">'+(v?'Сохранить изменения':'Создать приглашение')+'</button></form><div id="vResult"></div><button id="vBack">← К списку</button>');
 $('vRole').value=v?.role||'view';
 $('vRole').onchange=()=>{$('roleHint').textContent=$('vRole').value==='full'?'Можно менять карточки видимых ПК. Выберите ниже, к каким ПК разрешить SSH.':'Доступны поиск и просмотр выбранных веток без SSH.'};
 $('vRole').onchange();
 const readScope=accessPicker(v);
 if(v){$('vLogin').value=v.login;$('vLogin').readOnly=true;$('vIPs').value=v.ips.join(', ')}
 $('vBack').onclick=async()=>viewerPanel(await api('account'));
 $('viewerForm').onsubmit=async e=>{
  e.preventDefault();
  const role=$('vRole').value;
  const scope=readScope();
  if(scope.sites&&Object.keys(scope.sites).length===0){$('err').textContent='Отметьте хотя бы одну площадку или сектор.';return}
  if(role==='full'&&(v?.role!=='full'||JSON.stringify(scope)!==JSON.stringify(v.scope))&&!confirm('Подтвердите полный доступ для '+$('vLogin').value+'. '+(scope.ssh===null?'SSH разрешён для всех видимых ПК, включая новые.':'Выбрано ПК для SSH · '+scope.ssh.length)))return;
  $('vSave').disabled=true;$('err').textContent='';
  try{
   const r=await api('viewer',{role,scope,mode:v?'edit':'create',login:$('vLogin').value.trim(),ips:$('vIPs').value});
   if(v)return viewerPanel(await api('account'));
   if(!$('viewerForm')||!modal.open)return;
   $('viewerForm').remove();
   modal.addEventListener('close',()=>{if($('vCode'))$('vCode').textContent=''},{once:true});
   $('vResult').innerHTML='<h3>Одноразовый код</h3><code id="vCode">'+esc(r.code)+'</code><p>Действует до '+date(r.until)+'. Передайте его лично по защищённому каналу. После закрытия окна код больше не показывается.</p>'+
   (c.running?'<code>https://'+esc(c.host)+':'+c.port+'/view</code>':'<p>Сначала включите приём HTTPS.</p>')+'<p>На странице входа выберите «Первый вход по приглашению», задайте пароль от 12 символов и подтвердите 2FA.</p>'
  }catch(err){if($('vSave')){$('vSave').disabled=false;$('err').textContent=err.message}}
 }
}

function accessPicker(v){
 const old=v?.scope||{sites:null,ssh:[]};
 const branches=sites.map(s=>({...s,units:[{id:0,name:'Без сектора'},...sectors.filter(x=>x.org===s.org)]}));
 const pcs=rows.filter(r=>!r.is_local);
 const check=(attr,name)=>'<label><input type="checkbox" '+attr+'><span>'+esc(name)+'</span></label>';
 $('accessPicker').innerHTML='<div class="scopeGrid"><div><h3>1. Видимость</h3><select id="scopeMode" aria-label="Видимость"><option value="all">Все организации, включая новые</option><option value="some">Только выбранные ветки</option></select>'+
 '<div id="scopeTree" class="scopeBox">'+orgs.map((org,i)=>'<div class="scopeOrg">'+check('data-orgpick="'+i+'"',org)+branches.filter(s=>s.org===org).map(s=>'<div class="scopeSite">'+check('data-sitepick="'+s.id+'"',s.place)+'<div>'+s.units.map(x=>check('data-part="'+x.id+'"',x.name)).join('')+'</div></div>').join('')+'</div>').join('')+'</div>'+
 '<p>Галочка у площадки включает и будущие секторы. У организации выбираются её текущие площадки.</p></div>'+
 '<div id="sshPicker"><h3>2. Доступ по SSH</h3><select id="sshMode" aria-label="Разрешение SSH"><option value="none">Запретить SSH</option><option value="some">Только выбранные компьютеры</option><option value="all">Все видимые ПК, включая новые</option></select>'+
 '<div id="sshChoose"><input type="search" id="sshSearch" placeholder="Имя, адрес, ФИО, кабинет" aria-label="Найти компьютер для SSH"><div class="scopeBox" id="sshCandidates"></div></div>'+
 '<p>Для подключения нужен ключ NodeHarbor на клиенте. Разрешение для ПК без ключа начнёт действовать после настройки SSH.</p></div></div><div id="scopeTotal" role="status"></div>';
 const tree=$('scopeTree'),list=$('sshCandidates');
 const all=q=>[...tree.querySelectorAll(q)];
 const siteBox=id=>tree.querySelector('[data-sitepick="'+id+'"]');
 const parts=b=>[...b.closest('.scopeSite').querySelectorAll('[data-part]')];
 const setSite=(b,on)=>{b.checked=on;b.indeterminate=false;for(const x of parts(b))x.checked=on};
 const mode=$('scopeMode'),sshMode=$('sshMode');
 mode.value=old.sites===null?'all':'some';
 sshMode.value=v?.role==='full'?(old.ssh===null?'all':old.ssh.length?'some':'none'):'none';
 for(const s of branches){
  const b=siteBox(s.id),rule=old.sites?.[s.id];
  if(rule===null)setSite(b,true);
  else for(const x of parts(b))x.checked=rule?.includes(+x.dataset.part)||false
 }
 list.innerHTML=pcs.map(r=>'<label><input type="checkbox" data-allow="'+r.id+'" '+(old.ssh?.includes(r.id)?'checked':'')+'><span><b>'+esc(r.label||r.host)+'</b>'+esc(r.label?' · '+r.host:'')+'<small>'+esc([groups[r.site],sectorName(r),r.person,r.room?'Каб. '+r.room:'',r.paired&&r.nodeFP?'':'Без ключа'].filter(Boolean).join(' · '))+'</small></span></label>').join('')+'<p id="noCandidates">Нет подходящих компьютеров</p>';
 const boxes=[...list.querySelectorAll('input')];
 let result;
 function update(){
  const rules=mode.value==='all'?null:{};
  tree.hidden=!rules;
  for(const b of all('[data-sitepick]')){
   const ids=parts(b).filter(x=>x.checked).map(x=>+x.dataset.part);
   b.indeterminate=!b.checked&&ids.length>0;
   if(rules&&(b.checked||ids.length))rules[b.dataset.sitepick]=b.checked?null:ids
  }
  for(const b of all('[data-orgpick]')){
   const children=[...b.closest('.scopeOrg').querySelectorAll('[data-sitepick]')];
   b.checked=children.every(x=>x.checked);
   b.indeterminate=!b.checked&&children.some(x=>x.checked||x.indeterminate)
  }
  const visible=r=>!rules||rules[r.site]===null||!!rules[r.site]?.includes(r.sector);
  const full=$('vRole').value==='full';
  $('sshPicker').hidden=!full;
  $('sshChoose').hidden=sshMode.value!=='some';
  const query=$('sshSearch').value.toLowerCase().trim();
  let n=0,eligible=0;
  const ids=[];
  boxes.forEach((b,i)=>{
   const el=b.parentElement,yes=visible(pcs[i]);
   if(!yes)b.checked=false;
   if(yes)eligible++;
   if(yes&&b.checked)ids.push(pcs[i].id);
   el.hidden=!yes||!el.textContent.toLowerCase().includes(query);
   if(!el.hidden)n++
  });
  $('noCandidates').hidden=n>0;
  const ssh=!full||sshMode.value==='none'?[]:sshMode.value==='some'?ids:null;
  result={sites:rules,ssh};
  $('scopeTotal').innerHTML='<b>Видно ПК · '+rows.filter(visible).length+'</b><b>Разрешено по SSH · '+(ssh===null?eligible:ssh.length)+'</b>'+(rules&&full?'<span>Общий журнал скрыт. Менять структуру нельзя.</span>':'')
 }
 tree.onchange=e=>{
  const b=e.target;
  if(b.hasAttribute('data-orgpick'))for(const x of b.closest('.scopeOrg').querySelectorAll('[data-sitepick]'))setSite(x,b.checked);
  else if(b.hasAttribute('data-sitepick'))setSite(b,b.checked);
  else b.closest('.scopeSite').querySelector('[data-sitepick]').checked=false;
  update()
 };
 mode.onchange=sshMode.onchange=list.onchange=$('sshSearch').oninput=update;
 $('vRole').addEventListener('change',update);
 $('sshSearch').onkeydown=e=>{if(e.key==='Enter')e.preventDefault()};
 update();
 return ()=>result
}
