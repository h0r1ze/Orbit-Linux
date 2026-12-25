'use strict';

function importPanel(users=false,file=null){
 const staff=users==='staff';
 const about=staff?
  '<p>Перенос ФИО и кабинетов между одинаковыми карточками. Сверяются адрес, организация, площадка и сектор. Пустые поля не удаляют сохранённые значения.</p><button id="exportStaff">Экспорт сотрудников</button><h3>Импорт сотрудников</h3>':users?
  '<p>Загрузите файл администраторов NodeHarbor. Новые записи останутся без доступа до отправки приглашения. Существующие логины будут пропущены.</p>':
  '<p>Скопируйте скрипт на рабочий компьютер и запустите в его папке <code>python3 -I collect.py --card</code>. Заполните данные о размещении и перенесите полученный JSON на сервер.</p><a download="collect.py" href="/collect.py">Скачать скрипт для Linux</a>';
 show(staff?'ФИО и кабинеты':users?'Импорт администраторов':'Импорт ПК из файла','<div id="transferPanel">'+about+
  '<label>Файл JSON<input id="importData" type="file" accept=".json,application/json"></label><div id="transferPreview" aria-live="polite"></div></div>');
 if(staff)$('exportStaff').onclick=async()=>{
  try{
   const data=await api('export-staff');
   if(!data.people.length)throw Error('В реестре ещё нет ФИО или кабинетов.');
   saveFile('nodeharbor-staff.json',data)
  }catch(e){$('err').textContent=e.message}
 };
 const input=$('importData'),box=$('transferPreview');
 let version=0;
 async function read(f){
  const current=++version;
  box.replaceChildren();$('err').textContent='';
  if(!f)return;
  try{
   if(f.size>1500000)throw Error('Размер файла превышает 1,5 МБ.');
   let data;
   try{data=JSON.parse(await f.text())}catch{throw Error('Не удалось прочитать JSON. Проверьте файл.')}
   if(data?.format!==(staff?'orbit-staff-1':users?'orbit-admins-1':'orbit-pc-2'))throw Error(staff?'Откройте экспорт сотрудников.':users?'Выберите экспорт администраторов NodeHarbor.':'Нужен файл из collect.py --card.');
   const plan=await api('import-file',{data});
   if(!box.isConnected||current!==version)return;
   const lines=items=>'<ul>'+items.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>';
   box.innerHTML='<h3>Проверьте перед импортом</h3>'+lines(plan.changes)+
    (plan.skipped.length?'<h3>Будет пропущено</h3>'+lines(plan.skipped):'')+
    (plan.changes.length?'<p>'+(staff?'Проверьте изменения ФИО и кабинетов.':users?'Сверьте IP и права каждого администратора перед выдачей приглашения.':'Проверьте источник файла и адрес. Автоматический опрос новых ПК отключён. Файл не подтверждает связь по SSH.')+'</p><button class="primary" id="applyImport">Подтвердить импорт</button>':'<p>Новых записей нет.</p>');
   if(!$('applyImport'))return;
   const apply=$('applyImport');
   apply.onclick=async()=>{
    apply.disabled=input.disabled=true;
    try{
     await api('import-file',{data,confirm:plan.preview});
     await load();
     if(!box.isConnected||!modal.open)return;
     modal.close();
     if(users)viewerPanel(await api('account'));
     else{change(-1);const pc=rows.find(r=>r.host.toLowerCase()===data.host.toLowerCase());if(pc)detail(pc.id)}
     notify(staff?'Карточек обновлено · '+plan.changes.length:users?'Добавлено администраторов · '+plan.changes.length:'Карточка сохранена')
    }catch(e){if(box.isConnected)$('err').textContent=e.message;apply.disabled=input.disabled=false}
   }
  }catch(e){if(box.isConnected&&current===version)$('err').textContent=e.message}
 }
 input.onchange=()=>read(input.files[0]);
 if(file)read(file)
}
$('filePC').onclick=()=>importPanel();
function transferUsers(c){
 $('staffFiles').onclick=()=>importPanel('staff');
 $('importUsers').onclick=()=>importPanel(true);
 $('exportUsers').disabled=!c.viewers.length;
 $('exportUsers').onclick=async()=>{
  try{saveFile('nodeharbor-admins.json',await api('export-users'))}catch(e){notify(e.message)}
 };
 for(const b of document.querySelectorAll('[data-invite-user]'))b.onclick=async()=>{
  const v=c.viewers[+b.dataset.inviteUser];
  if(!confirm('Создать приглашение для '+v.login+'? Сверьте права и IP. Предыдущий код станет недействительным.'))return;
  b.disabled=true;
  try{
   const result=await api('viewer',{mode:'reinvite',login:v.login,ips:v.ips.join(',')});
   show('Приглашение · '+v.login,'<div id="vResult"><p>Личный код до '+date(result.until)+'</p><code id="vCode">'+esc(result.code)+'</code><p>Передайте код по защищённому каналу. После закрытия окна он больше не показывается.</p><code>https://'+esc(c.host)+':'+c.port+'/view</code></div>');
   modal.addEventListener('close',()=>{if($('vCode'))$('vCode').textContent='';if(view==='admins'&&!modal.open)$('admins').click()},{once:true})
  }catch(e){notify(e.message)}finally{b.disabled=false}
 }
}
