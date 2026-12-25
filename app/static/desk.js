'use strict';
let desk=null, opening=false;
const resume=document.createElement('button');
resume.id='resume';resume.hidden=true;resume.className='primary';
document.body.append(resume);
const message=s=>$('feedback').textContent=s;
function recipients(){
 return desk?[...desk.panes.values()].filter(p=>p.box.checked&&p.state==='active'):[]
}
function counts(){
 if(!desk)return;
 const all=[...desk.panes.values()],n=recipients().length;
 for(const p of all)p.el.classList.toggle('marked',p.box.checked&&p.state==='active');
 $('sessionCount').textContent='Активно '+all.filter(p=>p.state==='active').length+' из '+all.length;
 $('total').textContent='Получателей: '+n;
 $('send').textContent='Отправить · '+n;
 $('send').disabled=!n||!$('line').value.trim()||!!desk.broadcast;
 resume.textContent='❯_ Терминалы · '+all.length;
}
function toggleDesk(on){
 $('desk').hidden=!on;resume.hidden=on||!desk;
 for(const sel of ['aside','main'])document.querySelector(sel).inert=on;
 if(on)requestAnimationFrame(()=>{if(!desk)return;for(const p of desk.panes.values())p.fit.fit()});
}
$('leave').onclick=()=>toggleDesk(false);
resume.onclick=()=>toggleDesk(true);
function makePane(group,r){
 const el=document.createElement('div');el.className='pane';
 el.innerHTML='<div class="paneHead"><label><input type="checkbox" disabled><div><b>'+esc(r.host)+'</b><small>'+esc(groups[r.site])+(r.label?' · '+esc(r.label):'')+'</small></div></label><span>Подключение…</span><button title="Развернуть или свернуть">⛶</button><button title="Отключить">×</button></div><div class="screen"></div>';
 $('panes').append(el);
 const term=new Terminal({fontSize:14,fontFamily:'monospace',lineHeight:1.13,scrollback:1200,cursorBlink:true,disableStdin:true,allowProposedApi:false,theme:{background:'#101e31',foreground:'#e4ecf7',cursor:'#65efcc',green:'#56d7aa',brightGreen:'#72f4c3',blue:'#7ebaff',brightBlue:'#8ed8ff',selectionBackground:'#345974'}});
 const fit=new FitAddon.FitAddon();term.loadAddon(fit);
 const screen=el.querySelector('.screen'),box=el.querySelector('input'),status=el.querySelector('span');
 const p={id:String(r.id),r,el,box,status,term,fit,state:'waiting',input:'',closing:false};
 group.panes.set(p.id,p);
 term.onResize(({cols,rows})=>p.size=[cols,rows]);
 term.open(screen);fit.fit();
 p.observer=new ResizeObserver(()=>{if(screen.clientWidth&&screen.clientHeight)fit.fit()});p.observer.observe(screen);
 term.onData(s=>{
  if(p.state!=='active'||group!==desk)return;
  if(p.input.length+s.length>8192)return message('Слишком большой ввод. Разделите текст на части.');
  p.input+=s;schedule(group,0)
 });
 box.onchange=counts;
 const [zoom,close]=el.querySelectorAll('button');
 zoom.onclick=()=>{
  const large=el.classList.toggle('large');
  $('panes').classList.toggle('zoom',large);
  if(large){group.auto=false;for(const other of group.panes.values())other.box.checked=other===p&&p.state==='active';counts()}
  term.focus()
 };
 close.onclick=()=>{
  if(p.state==='closed'||confirm('Отключиться от '+r.host+'?')){
   p.closing=true;box.checked=false;box.disabled=true;term.options.disableStdin=true;
   counts();schedule(group,0);close.disabled=true
  }
 };
}
function schedule(g,delay){
 if(g!==desk||g.running||g.lost)return;
 clearTimeout(g.timer);g.timer=setTimeout(()=>pump(g),delay)
}
async function pump(g){
 if(g!==desk||g.running)return;
 g.running=true;
 const changes={};let budget=7600;
 for(const p of g.panes.values()){
  const change={};
  if(p.size){change.size=p.size;delete p.size}
  if(p.closing){change.close=true;p.closing=false;p.input=''}
  if(p.input&&budget){
   let end=Math.min(budget,p.input.length);
   if(/[\uD800-\uDBFF]/.test(p.input[end-1]))end--;
   if(end){change.input=p.input.slice(0,end);p.input=p.input.slice(end);budget-=end}
  }
  if(Object.keys(change).length)changes[p.id]=change
 }
 const send=g.broadcast&&budget===7600?g.broadcast:null;
 let delay=150;
 try{
  const result=await api('desk-io',{sid:g.sid,changes,...(send||{})});
  if(g!==desk)return;
  if(result.rejected){
   g.broadcast=null;$('line').disabled=false;
   message('Ввод отклонён. Одна из панелей недоступна или занята. Проверьте выбор и результат.')
  }else if(send){g.broadcast=null;$('line').value='';$('line').disabled=false;
   message('Предыдущая отправка · '+send.ids.length+' ПК. Сверьте результаты в панелях.');
   if(!modal.open&&!$('desk').hidden)$('line').focus()}
  for(const [id,res] of Object.entries(result.panes)){
   const p=g.panes.get(id);
   if(res.data){
    p.term.write(Uint8Array.from(atob(res.data),c=>c.charCodeAt(0)));delay=35
   }
   if(res.state!==p.state){
    p.state=res.state;const active=res.state==='active';
    p.status.textContent=active?'● Сеанс открыт':res.state==='closed'?'Завершён':'Подключение…';
    if(res.hint){
     p.status.textContent='Не подключено';
     const hint=document.createElement('div');hint.className='sshHint';hint.role='alert';
     hint.textContent=res.hint;p.el.querySelector('.screen').before(hint)
    }
    p.status.classList.toggle('live',active);
    p.box.disabled=!active;
    p.box.checked=active&&g.auto&&!$('panes').classList.contains('zoom');
    p.term.options.disableStdin=!active
   }
   if(p.input||p.closing)delay=0
  }
  if(g.broadcast)delay=0;
 }catch(e){
  if(g!==desk)return;
  g.lost=true;g.broadcast=null;$('line').disabled=true;
  message('Обмен остановлен. '+e.message+' Команда повторно не отправляется. Проверьте результат.');
  for(const p of g.panes.values()){
   p.box.checked=false;p.box.disabled=true;p.state='closed';p.term.options.disableStdin=true;
   p.status.textContent='Связь прервана';p.status.classList.remove('live')
  }
  api('desk-close',{sid:g.sid}).catch(()=>{})
 }finally{
  g.running=false;counts();schedule(g,delay)
 }
}
async function openDesk(selected){
 if(opening)return;
 if(desk){
  if(modal.open)modal.close();toggleDesk(true);
  message('Уже открыта группа. Для смены компьютеров завершите текущие сеансы.');return
 }
 opening=true;
 try{
  const {sid}=await api('desk-open',{ids:selected.map(r=>r.id)});
  if(modal.open)modal.close();
  desk={sid,panes:new Map(),auto:true};
  $('line').disabled=false;$('line').value='';$('panes').className='';
  $('desk').hidden=false;
  for(const r of selected)makePane(desk,r);
  toggleDesk(true);counts();schedule(desk,0);
  message('Дождитесь приглашения оболочки. Не отправляйте пароли через общую строку.')
 }catch(e){
  if(desk)endDesk();
  if(modal.open)$('err').textContent=e.message;else notify(e.message)
 }finally{opening=false}
}
function endDesk(){
 const g=desk;if(!g)return;
 clearTimeout(g.timer);desk=null;
 api('desk-close',{sid:g.sid}).catch(()=>notify('Не удалось подтвердить закрытие SSH. Проверьте сеансы.'));
 for(const p of g.panes.values()){p.observer.disconnect();p.term.dispose()}
 $('panes').replaceChildren();$('line').value='';toggleDesk(false);modal.replaceChildren()
}
$('disconnect').onclick=()=>{if(confirm('Завершить все встроенные SSH-сеансы?'))endDesk()};
$('allPanes').onclick=()=>{
 if($('panes').classList.contains('zoom'))return message('Вернитесь к сетке, чтобы выбрать все панели.');
 desk.auto=true;for(const p of desk.panes.values())p.box.checked=p.state==='active';counts()
};
$('noPanes').onclick=()=>{desk.auto=false;for(const p of desk.panes.values())p.box.checked=false;counts()};
$('panes').onchange=()=>{desk.auto=false};
$('line').oninput=()=>{desk.auto=false;counts();message('Проверьте адресатов и дождитесь пустой строки приглашения в каждой панели.')};
$('line').onpaste=e=>{if(/[\r\n]/.test(e.clipboardData.getData('text'))){e.preventDefault();message('Вставьте одну строку без переносов.')}};
$('line').onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing){e.preventDefault();$('send').click()}};
$('send').onclick=()=>{
 const line=$('line').value,selected=recipients();
 if(!selected.length||!line.trim())return;
 if(line.replaceAll(' ','').match(/[\p{Z}]/u))return message('Замените специальные пробелы обычными.');
 if(new TextEncoder().encode(line).length>3500||/[\p{C}\p{Zl}\p{Zp}]/u.test(line))return message('Введите одну строку до 3500 байт без управляющих символов.');
 const ids=selected.map(p=>p.id);
 desk.auto=false;
 show('Отправить на '+ids.length+' ПК?', '<pre>'+esc(line)+'</pre><div class="targets">'+selected.map(p=>'<div>'+esc(p.r.host)+' · '+esc(groups[p.r.site])+'</div>').join('')+'</div><p>Команда и Enter попадут в текущую строку каждой панели. Проверьте, что оболочки готовы и строки пусты.</p><button class="primary" id="confirmLine">Отправить · '+ids.length+'</button> <button id="cancelLine">Отмена</button>');
 $('cancelLine').onclick=()=>modal.close();
 $('confirmLine').onclick=()=>{
  if(selected.some(p=>p.state!=='active'||!p.box.checked))return $('err').textContent='Состав группы изменился. Проверьте панели.';
  desk.broadcast={line,ids};$('line').disabled=true;modal.close();counts();schedule(desk,0)
 }
};
modal.addEventListener('close',()=>{if(!modal.open&&$('confirmLine'))modal.replaceChildren()});
window.addEventListener('pagehide',()=>{
 if(delegated){if(panelSession)api('logout').catch(()=>{});return}
 if(desk)fetch('/api',{method:'POST',keepalive:true,headers:{'X-Orbit-Session':panelSession,Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({op:'desk-close',sid:desk.sid})}).catch(()=>{})
});
