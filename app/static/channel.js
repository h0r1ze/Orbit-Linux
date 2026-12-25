'use strict';
let server={name:'',minutes:0};
const intervals={0:'Вручную',15:'Каждые 15 мин',30:'Каждые 30 мин',60:'Каждый час',360:'Каждые 6 часов',1440:'Раз в сутки'};
function renderHub(){
 const received=rows.filter(r=>!r.is_local&&r.success&&!r.error);
 $('hub').innerHTML='<div><b>Главный сервер · '+esc(server.name)+'</b><span>HTTPS '+(server.receiving?'включён':'выключен')+' · Опрос SSH</span></div><div><b>'+received.length+' из '+rows.filter(r=>!r.is_local).length+'</b><span>Успешный последний сбор с удалённых ПК</span></div><button id="schedule">Сбор · '+intervals[server.minutes]+'</button>';
 $('schedule').onclick=()=>{
  show('Главный узел · '+server.name,'<p>Расписание опроса по SSH действует для всего реестра. Полученный отчёт клиента тоже обновляет время последнего сбора. Клиенты отправляют данные по HTTPS независимо от этого расписания. Удалённые машины отвечают через тот же сеанс SSH. Для местной карточки SSH не требуется.</p><label>Период обновления<select id="interval">'+Object.entries(intervals).map(([m,name])=>'<option value="'+m+'">'+name+'</option>').join('')+'</select></label><p>Опрос работает, пока запущен процесс «NodeHarbor». Просроченные записи будут опрошены в ближайшем цикле. Режим «Вручную» не останавливает внешний таймер systemd и проверку доступности.</p><button class="primary" id="setInterval">Сохранить</button>');
  $('interval').value=server.minutes;
  $('setInterval').onclick=()=>run('schedule',{minutes:Number($('interval').value)})
 }
}
function relTime(t){
 if(!t)return '—';
 const s=Math.max(0,Math.floor(Date.now()/1000-t));
 if(s<60)return 'только что';
 if(s<3600)return Math.floor(s/60)+' мин назад';
 if(s<86400)return Math.floor(s/3600)+' ч назад';
 return Math.floor(s/86400)+' дн назад'
}
function httpsFresh(r){
 return connected&&!!r.paired&&!!r.reported&&(Date.now()/1000-r.reported)<360
}
function channel(r){
 if(r.is_local)return 'Местный сбор';
 if(r.file_only)return r.delivery==='file'?'Отчёт из файла · без опроса':'Опрос SSH отключён';
 if(!connected)return 'Статус неизвестен';
 return ({up:'SSH · ключ проверен',down:'SSH · нет связи',error:'SSH · ошибка',unknown:'SSH · нет свежей проверки'})[sshLink(r)]
}
function assessment(r,v){
 if(!r.vpn_at)return ['unknown','Нет отчёта'];
 if(r.vpn_expected&&v.firewallIp)return r.vpn_expected===v.firewallIp?['up','IP совпадает']:['down','IP отличается'];
 if(v.firewallIp)return ['local',v.firewallIp];
 if(v.version==='Не найден')return ['unknown','Клиент не найден'];
 return ['error',v.fw==='Нет прав'?'Нет прав':v.diag||'Нет данных']
}
function shortChannel(r){
 const v=JSON.parse(r.vpn_info),[color,text]=assessment(r,v);
 const incoming=r.paired?'<span class="agentLine" title="'+esc(date(r.reported))+'">HTTPS · '+esc(relTime(r.reported))+'</span>':'';
 return '<div class="transport">'+incoming+'<b>'+channel(r)+'</b><span class="badge '+color+'">ViPNet · '+esc(text)+'</span></div>'
}
function kv(data){
 return Object.entries(data).map(([k,v])=>'<div class="kv"><span>'+esc(k)+'</span><b>'+esc(v||'—')+'</b></div>').join('')
}
function reportCard(r,a){
 const v=JSON.parse(r.vpn_info),[color,text]=assessment(r,v);
 const line=(n,u)=>n?n+' '+u:'';
 const st=sshLink(r),hf=httpsFresh(r);
 const sshBadge=r.is_local?'<span class="badge local">SSH · не требуется</span>':r.file_only?'<span class="badge unknown">SSH · отключён</span>':'<span class="badge '+st+'">SSH · '+esc(links[st])+'</span>';
 const httpsBadge=r.paired?'<span class="badge '+(hf?'up':'error')+'" title="'+esc(date(r.reported))+'">HTTPS · '+(hf?'✓ ':'✕ ')+esc(relTime(r.reported))+'</span>':(!r.is_local?'<span class="badge unknown">HTTPS · не привязан</span>':'');
 const problem=needsHelp(r)?'<div class="warn cardWarn">'+esc(r.ssh_hint||r.error||(r.paired&&!hf?'Нет свежего отчёта по HTTPS.':r.ssh_diag?'Есть замечания диагностики SSH.':'Проверьте подключение и отчёты.'))+'</div>':'';
 const meta={'ФИО':r.person,'Кабинет':r.room,'Сектор':sectorName(r),'Группа':groups[r.site],'Адрес SSH':r.host,'Последний ответ':r.is_local?'Этот ПК':(r.seen?relTime(r.seen)+' ('+date(r.seen)+')':'Нет данных'),'Проверка связи':date(r.probed),'Сбор':r.error||names[state(r)],'Дата отчёта':date(r.success)};
 if(r.delivery==='file')meta['Источник']='Импорт JSON';
 const system={'Хост':a.hostname,'ОС':a.distro,'Ядро':a.kernel,'Архитектура':a.arch,'Производитель':a.vendor,'Модель':a.model,'BIOS':a.bios,'Процессор':a.cpu,'Логических CPU':a.cores,'Нагрузка 1 / 5 / 15 мин':a.load,'ОЗУ':line(a.ram,'ГиБ'),'Доступно ОЗУ':line(a.available,'ГиБ'),'Подкачка':line(a.swap,'ГиБ'),'Свободно на /':a.free?a.free+' из '+a.disk+' ГиБ':'','Занято на /':line(a.usage,'%'),'Накопители':a.drives,'Время работы':line(a.uptime,'ч')};
 const transport={'Главный узел':server.name,'Отчёт':r.success?(r.is_local?'Локальный':(r.delivery==='file'?'Импорт JSON':r.delivery==='https'?'Клиент → HTTPS':'Защищён SSH при сборе')):'Нет данных','Объём JSON':r.received?Math.ceil(r.received/1024*10)/10+' КиБ':'','Время сбора':r.elapsed?r.elapsed+' мс':''};
 if(r.nodeFP){meta['Пользователь SSH']=r.sshuser;meta['Ключ узла SSH']=r.nodeFP}
 if(r.paired)transport['Клиент · последний отчёт']=date(r.reported);
 if(!r.is_local&&r.delivery==='ssh')Object.assign(transport,{'Источник по SSH':a.ssh_from,'Адрес назначения':a.ssh_to,'Порт SSH':a.ssh_port});
 if(!r.is_local&&r.delivery==='ssh'&&v.firstVirtualIp&&r.success&&!r.error&&r.vpn_at&&Math.abs(r.vpn_at-r.success)<120){
  const peer=r.vpn_source==='server'?a.ssh_to:a.ssh_from;
  if(peer)transport['SSH и виртуальный IP']=peer===v.firstVirtualIp?'Адрес совпадает':'Адреса различаются';
 }
 const vpnCore={'Версия клиента':v.version,'Экран ViPNet':v.fw,'firewallIp':v.firewallIp,'Ожидаемый IP':r.vpn_expected};
 const vpnExtra={'Диагностика узла':v.diag,'ID из ответа':v.node,'Виртуальный IP':v.firstVirtualIp,'UDP-порт':v.accessUdpPort,'Шифрование в записи':v.encryption,'Видимость':v.visibility,'Тип прокси':v.proxyType,'ID пересылки':v.forwardId,'Точка доступа':v.accessIp,'Порт точки':v.accessPort,'Реальных адресов':v.numRealIps,'Адресов туннелей':v.numTunnelingIps};
 return '<div class="chRow cardCh">'+sshBadge+httpsBadge+'</div>'+problem+
 '<div class="reportGrid"><div><h3>Компьютер</h3>'+kv(meta)+
 '<details open><summary>Система и ресурсы</summary>'+kv(system)+'</details>'+
 '<details><summary>Сетевые интерфейсы и канал</summary><div id="liveLink">'+channel(r)+'</div>'+kv(transport)+
 '<p>Проверка SSH не подтверждает прохождение пакетов через ViPNet. '+(r.is_local?'':'Адреса показаны со стороны ПК.')+'</p>'+
 '<div class="netlist">'+esc(a.interfaces||'Нет данных').replaceAll(' · ','<br>')+'</div></details></div>'+
 '<div><div class="vpnTitle"><h3>ViPNet Client</h3><span class="badge '+color+'">'+esc(text)+'</span></div><p>Источник · '+(r.vpn_source==='server'?'Главный узел':'Этот ПК в реестре')+' · '+date(r.vpn_at)+'</p>'+
 (r.error&&r.vpn_source==='pc'&&r.vpn_at?'<p class="warn">Показан предыдущий отчёт. Последний сбор не удался.</p>':'')+
 kv(vpnCore)+
 (r.vpn_source==='server'?'<h3>На выбранном компьютере</h3>'+kv({'Версия клиента':a.version,'Экран ViPNet':a.fw}):'')+
 '<details class="cardFold"><summary>Подробности и настройка ViPNet</summary>'+kv(vpnExtra)+
 '<p class="explain">firewallIp — адрес из записи узла. Фактический маршрут ViPNet не подтверждён.</p>'+
 '<div class="vpnForm"><label>Где запросить запись<select id="vpnSource"><option value="pc">На выбранном ПК</option><option value="server">На главном узле</option></select></label>'+
 '<label>ID узла в связях ViPNet<input id="vpnNode" maxlength="8" placeholder="8 символов, 0–9 и A–F" autocomplete="off"></label>'+
 '<label>Ожидаемый firewallIp<input id="vpnExpected" placeholder="Необязательно" maxlength="45"></label>'+
 '<p>На главном узле укажите ID выбранного ПК. Для обратной проверки на ПК укажите ID главного узла.</p><button id="vpnSave">Сохранить и проверить</button><details><summary>Разобрать вывод вручную</summary><p>Укажите выше ID и вставьте блок Node row. Текст обрабатывается локально и не сохраняется в реестре.</p><textarea maxlength="12000" id="vpnText" aria-label="Текст диагностики" placeholder="Node row…"></textarea><button id="parseVpn">Проверить текст</button><div id="vpnManual"></div></details></div></details>'+
 '<details id="pcHistory" class="cardFold"><summary>История событий ПК</summary><div id="pcEvents">Откройте для загрузки…</div></details></div></div>'
}
function bindReport(r){
 const entries=modal.querySelectorAll('.reportGrid .kv b');
 for(const value of entries){
  const name=value.previousElementSibling.textContent;
  if(name==='Проверка связи')value.id='whenChecked';
  if(name==='Последний ответ')value.id='whenSeen'
 }
 if(r.file_only)$('vpnSave').hidden=true;
 $('vpnSource').value=r.vpn_source;$('vpnNode').value=r.vpn_id;$('vpnExpected').value=r.vpn_expected;
 $('parseVpn').onclick=async()=>{
  const out=$('vpnManual');
  try{
   const {values:v}=await api('vpn-preview',{node:$('vpnNode').value.trim(),text:$('vpnText').value});
   const expected=$('vpnExpected').value.trim();
   out.innerHTML='<p>Ручной разбор · соединение не проверялось</p>'+kv({'Результат':v.diag,'Узел':v.node,'firewallIp':v.firewallIp,'Сверка IP':v.firewallIp&&expected?(v.firewallIp===expected?'Совпадает':'Отличается'):'','Виртуальный IP':v.firstVirtualIp,'UDP':v.accessUdpPort,'Шифрование':v.encryption,'Точка доступа':v.accessIp});
  }catch(e){out.textContent=e.message}
 };
 $('vpnSave').onclick=async()=>{
  if(busy)return;
  $('vpnSave').disabled=true;
  try{
   await api('vpn-settings',{id:r.id,source:$('vpnSource').value,node:$('vpnNode').value.trim(),expected:$('vpnExpected').value.trim()});
   await collectRows([r.id],true)
  }catch(e){if($('err'))$('err').textContent=e.message}
  finally{if($('vpnSave'))$('vpnSave').disabled=false}
 }
}
async function collectRows(ids,reopen){
 if(!ids.length||busy)return;
 busy=true;refreshChoice();$('sync').disabled=true;
 const btn=reopen?$('check'):$('selected');
 btn.disabled=true;btn.textContent='Собираем…';
 if(reopen&&$('vpnSave'))$('vpnSave').textContent='Идёт сбор…';
 try{
  const result=await api('selected',{ids});
  await load();
  if(reopen&&modal.open&&$('check')&&+modal.dataset.id===ids[0]){
   detail(ids[0]);modal.scrollTop=0
  }else if(!modal.open){
   const current=ids.map(id=>rows.find(r=>r.id===id)).filter(Boolean);
   show('Отчёты · '+result.done+' из '+ids.length,'<div class="compare">'+current.map(r=>{
    const v=JSON.parse(r.vpn_info),a=JSON.parse(r.info);
    return '<button data-report="'+r.id+'"><b>'+esc(r.host)+'</b><span>'+esc(r.error||a.distro||'—')+'</span><span>'+esc(channel(r))+'</span><span>ViPNet Client · '+esc(v.firewallIp||assessment(r,v)[1])+'</span></button>'
   }).join('')+'</div><p>Выберите строку, чтобы открыть подробности. При ошибке доступны данные предыдущего отчёта.</p>');
   modal.querySelectorAll('[data-report]').forEach(b=>b.onclick=()=>detail(+b.dataset.report))
  }
 }catch(e){if(modal.open)$('err').textContent=e.message;else notify(e.message)}
 finally{busy=false;$('sync').disabled=false;refreshChoice();if($('check')){$('check').disabled=false;$('check').textContent='Собрать'}if($('vpnSave'))$('vpnSave').textContent='Сохранить и проверить'}
}
