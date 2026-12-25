'use strict';
const $=id=>document.getElementById(id);
let session='',nonce='',mode='login',data=null,timer,interacted=0;
const labels={up:'В сети',down:'Нет связи',local:'Локально',agent:'Клиент HTTPS',error:'Ошибка SSH',unknown:'Неизвестно'};
const esc=s=>String(s??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
$('status').innerHTML='<option value="">Все статусы</option>'+Object.entries(labels).map(([v,n])=>'<option value="'+v+'">'+n+'</option>').join('');
async function send(op,args={}){
 const res=await fetch('/view/api',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+session},body:JSON.stringify({op,...args})});
 const result=await res.json();
 if(!res.ok)throw Error(result.error||'Доступ закрыт. Проверьте разрешённый IP.');
 return result
}
function reset(reason){
 $('accessTitle').textContent='Удалённая панель';clearInterval(timer);session='';nonce='';data=null;
 $('form').reset();$('login').readOnly=false;$('panel').hidden=$('exit').hidden=true;$('auth').hidden=false;
 $('tree').replaceChildren();$('query').value='';$('error').textContent=reason||'';setMode('login')
}
function setMode(next){
 mode=next;
 $('codeBox').hidden=next!=='activate';$('invite').required=next==='activate';
 $('credentials').hidden=next==='activate';$('password').required=$('otp').required=next!=='activate';
 $('setup').hidden=next!=='finish';$('login').readOnly=next==='finish';
 $('submit').textContent=next==='login'?'Войти':next==='activate'?'Настроить 2FA':'Подтвердить и войти';
 $('mode').textContent=next==='login'?'Первый вход по приглашению':'Вернуться ко входу';
 $('password').autocomplete=next==='finish'?'new-password':'current-password';
 if(next!=='finish'){$('secret').textContent='';$('qr').width=0;nonce=''}
}
$('mode').onclick=()=>{const activate=mode==='login';reset();if(activate)setMode('activate')};
$('form').onsubmit=async e=>{
 e.preventDefault();$('submit').disabled=true;$('error').textContent='';
 try{
  const result=await send(mode,{login:$('login').value.trim(),password:$('password').value,code:mode==='activate'?$('invite').value.trim():$('otp').value.trim(),nonce});
  if(result.nonce){
   setMode('finish');nonce=result.nonce;$('secret').textContent=result.secret;$('invite').value='';
   const c=$('qr');c.width=c.height=(result.matrix.length+8)*5;
   const ctx=c.getContext('2d');ctx.fillStyle='white';ctx.fillRect(0,0,c.width,c.height);ctx.fillStyle='black';
   result.matrix.forEach((row,y)=>[...row].forEach((v,x)=>{if(v==='1')ctx.fillRect((x+4)*5,(y+4)*5,5,5)}));return
  }
  if(result.role==='full'){
   sessionStorage.setItem('orbitDelegate',result.session);location.replace('/console');return
  }
  reset();$('accessTitle').textContent='Только просмотр';session=result.session;$('auth').hidden=true;$('panel').hidden=$('exit').hidden=false;
  interacted=Date.now();timer=setInterval(refresh,5000);await refresh()
 }catch(err){$('error').textContent=err.message}finally{$('submit').disabled=false}
};
async function refresh(){
 const key=session;
 try{const state=await send('state');if(session===key&&key){data=state;render()}}
 catch(e){if(session===key)reset('Просмотр остановлен. Войдите заново.')}
}
function render(){
 if(!data)return;
 const folded=new Set([...document.querySelectorAll('details:not([open])')].map(e=>e.dataset.branch));
 const q=$('query').value.trim().toLowerCase(),filter=$('status').value,unit=$('group').selectedIndex;
 const groups=new Map();
 for(const site of [...data.sites].sort((a,b)=>a.pos-b.pos)){
  if(!groups.has(site.org))groups.set(site.org,new Map())
 }
 let n=0;
 for(const r of data.rows){
  const site=data.sites.find(s=>s.id===r.site),sector=data.sectors.find(x=>x.id===r.sector)?.name||'Без сектора';
  let status=r.is_local?'local':data.now-r.probed<150&&r.link?r.link:'unknown';
  if(status!=='up'&&r.paired&&data.now-r.reported<360)status='agent';
  if((filter&&filter!==status)||![r.host,r.label,r.person,r.room,site.org,site.place,sector].join(' ').toLowerCase().includes(q))continue;
  const branches=groups.get(site.org),name=unit?sector:site.place;
  if(!branches.has(name))branches.set(name,[]);
  branches.get(name).push('<div class="pc"><b>'+esc(r.label||r.host)+'<small>'+esc(r.label?r.host:'')+'</small></b><span>'+esc(r.person||'ФИО не указано')+'</span><span>'+esc(unit?site.place:sector)+'<small>Каб. '+esc(r.room||'—')+'</small></span><b class="'+status+'">● '+labels[status]+'</b></div>');n++
 }
 let i=0;
 function branch(name,count,html){
  const id=++i;return '<details data-branch="'+id+'" '+(folded.has(String(id))?'':'open')+'><summary>'+esc(name)+' · '+count+' ПК</summary>'+html+'</details>'
 }
 $('summary').textContent='Найдено ПК · '+n+'　Обновлено в '+new Date(data.now*1000).toLocaleTimeString('ru-RU');
 $('tree').innerHTML=[...groups].map(([org,map])=>map.size||(!q&&!filter)?branch(org,[...map.values()].flat().length,[...map].map(([name,items])=>branch(name,items.length,items.join(''))).join('')):'').join('')
}
for(const id of ['query','group','status'])$(id).oninput=render;
$('exit').onclick=()=>{send('logout').catch(()=>{});reset()};
for(const event of ['pointerdown','keydown'])document.addEventListener(event,()=>{
 if(session&&Date.now()-interacted>30000){interacted=Date.now();send('touch').catch(()=>reset())}
});
window.addEventListener('pagehide',()=>reset());
