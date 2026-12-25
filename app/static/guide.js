'use strict';
(()=>{
 const guide=$('guide'),pop=$('guidePop'),main=document.querySelector('main');
 const page=$('page'),search=$('guideSearch'),menu=$('topics');
 const groups={0:'Начало работы',5:'Ежедневные задачи',9:'Терминалы',11:'Обслуживание',14:'Доступ и привязка',16:'Перенос данных'};
 const number=i=>String(i+1).padStart(2,'0');
 let chapters=[],current=0,previousY=0,request=null;
 const norm=s=>s.toLowerCase().replaceAll('ё','е');
 const plain=s=>s.replace(/[*\x60#]/g,'').replace(/\[([^\]]+)\]\([^)]+\)/g,'$1');
 const imgNames=['demo-updates.png', 'demo-scope.png', 'demo-admins.png', 'demo-roles.png', 'demo-vipnet.png', 'demo-selection.png', 'demo-embedded.png'];
 function inline(s){
  const items=s.split(/(\*\*[^*]+\*\*|\x60[^\x60]+\x60|\[[^\]]+\]\([^)]+\))/g);
  return items.map(x=>{
   if(x.startsWith('**'))return '<strong>'+esc(x.slice(2,-2))+'</strong>';
   if(x.startsWith('\x60'))return '<code>'+esc(x.slice(1,-1))+'</code>';
   const link=x.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
   if(link&&link[2].startsWith('images/'))link[2]=link[2].slice(7);
   if(link&&imgNames.includes(link[2]))return '<details class="gShot"><summary>'+esc(link[1])+'</summary><img loading="lazy" src="/guide/'+link[2]+'" alt="Снимок интерфейса"></details>';
   if(link&&/^https:\/\/[a-zA-Z0-9._\-\/]+$/.test(link[2]))return '<a rel="noopener noreferrer" target="_blank" href="'+link[2]+'">'+esc(link[1])+' ↗</a>';
   return esc(x)
  }).join('')
 }
 function format(body){
  const lines=body.split('\n');let output='';
  for(let i=0;i<lines.length;){
   const line=lines[i++];
   if(!line.trim())continue;
   if(line.startsWith('### ')){output+='<h3>'+esc(line.slice(4))+'</h3>';continue}
   if(line.startsWith('\x60\x60\x60')){
    const code=[];while(i<lines.length&&!lines[i].startsWith('\x60\x60\x60'))code.push(lines[i++]);
    i++;output+='<pre>'+esc(code.join('\n'))+'</pre>';continue
   }
   if(line.startsWith('|')){
    let row=line,html='',h=true;
    while(row&&row.startsWith('|')){
     const tag=h?'th':'td';
     if(!row.startsWith('|---'))html+='<tr>'+row.slice(1,-1).split('|').map(v=>'<'+tag+'>'+inline(v.trim())+'</'+tag+'>').join('')+'</tr>';
     h=false;row=lines[i];if(row?.startsWith('|'))i++
    }
    output+='<div class="gTable"><table>'+html+'</table></div>';continue
   }
   if(/^\d+\. |^- /.test(line)){
    const ordered=line[0]!=='-', tag=ordered?'ol':'ul',match=ordered?/^\d+\. /:/^- /;
    let item=line;output+='<'+tag+'>';
    while(item&&match.test(item)){output+='<li>'+inline(item.replace(match,''))+'</li>';item=lines[i];if(item&&match.test(item))i++}
    output+='</'+tag+'>';continue
   }
   if(line.startsWith('[')){output+='<div class="gRefs">'+inline(line).replaceAll(' · <a',' <a').replaceAll(' · <details',' <details')+'</div>';continue}
   output+='<p'+(/^\*\*(Важно|Пример\.|Готово|Общая строка|Защищённый канал)/.test(line)?' class="gTip"':'')+'>'+inline(line)+'</p>'
  }
  return output
 }
 function index(){
  menu.innerHTML=chapters.map((c,i)=>(groups[i]?'<div class="gGroup">'+groups[i]+'</div>':'')+
    '<button data-page="'+i+'"'+(i===current?' aria-current="page"':'')+'><span>'+number(i)+'</span>'+esc(c.name)+'</button>').join('');
  const active=menu.querySelector('[aria-current]');
  if(active)menu.scrollTop=active.offsetTop-menu.offsetTop-menu.clientHeight/2
 }
 function top(){
  if(pop.open)guide.querySelector('.gLayout').scrollTop=0;else window.scrollTo(0,Math.max(0,guide.getBoundingClientRect().top+window.scrollY-28))
 }
 function topic(i,words=[]){
  if(!chapters[i])return;
  current=i;index();search.value='';
  const c=chapters[i];
  const before=chapters[i-1],after=chapters[i+1];
  page.innerHTML='<div class="gHero"><small>РАЗДЕЛ '+number(i)+' / '+chapters.length+'</small><h2>'+esc(c.name)+'</h2></div><div class="gBody">'+(i===0?'<div class="gQuick">'+[17,16,14,15,5,9].map(n=>'<button data-page="'+n+'">'+esc(chapters[n].name)+'</button>').join('')+'</div>':'')+format(c.body)+'</div><div class="gFoot">'+
    (before?'<button data-page="'+(i-1)+'">← '+esc(before.name)+'</button>':'')+
    (after?'<button data-page="'+(i+1)+'">'+esc(after.name)+' →</button>':'<button data-page="0">К началу ↑</button>')+'</div>';
  if(words.length){
   const walker=document.createTreeWalker(page.querySelector('.gBody'),NodeFilter.SHOW_TEXT);
   const nodes=[];while(walker.nextNode())nodes.push(walker.currentNode);
   for(const node of nodes){
    const value=node.textContent,lower=norm(value);
    const word=words.find(w=>lower.includes(w));if(!word)continue;
    const pos=lower.indexOf(word),mark=document.createElement('mark');
    mark.textContent=value.slice(pos,pos+word.length);
    node.replaceWith(value.slice(0,pos),mark,value.slice(pos+word.length))
   }
  }
  top();
  if(words.length)page.querySelector('mark')?.scrollIntoView({block:'center'})
 }
 function find(){
  const q=norm(search.value.trim());
  if(!q){topic(current);search.focus();return}
  const words=q.split(/\s+/).slice(0,8);
  const hits=[];
  chapters.forEach((c,i)=>{
   const body=plain(c.body).replace(/\s+/g,' '),text=norm(body);
   if(!words.every(w=>norm(c.name).includes(w)||text.includes(w)))return;
   const start=Math.max(0,text.indexOf(words[0])-55);
   hits.push('<button class="gHit" data-result="'+i+'"><b>'+number(i)+' · '+esc(c.name)+'</b><span>'+(start?'…':'')+esc(body.slice(start,start+180))+'…</span></button>')
  });
  page.innerHTML='<div class="gBody"><h2>Найдено разделов · '+hits.length+'</h2>'+hits.join('')+(hits.length?'':'<p>Попробуйте одно слово, например «ключ», «сбор» или «ViPNet».</p>')+'<button data-page="'+current+'">Вернуться к разделу</button></div>';
  top()
 }
 async function open(i=0){
  if(!guide.hidden)return;
  previousY=window.scrollY;
  if(!unlocked||modal.open||!$('desk').hidden){pop.append(guide);pop.showModal()}
  else{main.classList.add('reading');$('guideBtn').classList.add('active')}
  guide.hidden=false;
  try{
   if(!request)request=fetch('/guide.md').then(r=>{if(!r.ok)throw Error();return r.text()});
   const content=await request;
   if(!chapters.length)chapters=content.split(/^## /m).slice(1).map(block=>{
    const cut=block.indexOf('\n');return {name:block.slice(0,cut),body:block.slice(cut+1)}
   });
   if(!guide.hidden){topic(i);$('exitGuide').focus({preventScroll:true})}
  }catch{request=null;page.textContent='Не удалось прочитать docs/guide.md. Проверьте комплектность архива и запустите программу заново.'}
 }
 function exit(){
  guide.hidden=true;main.classList.remove('reading');$('guideBtn').classList.remove('active');
  if(pop.open){pop.close();main.append(guide)}
  window.scrollTo(0,previousY)
 }
 $('guideBtn').onclick=()=>open();
 $('exitGuide').onclick=exit;
 $('printGuide').onclick=()=>window.print();
 pop.oncancel=e=>{e.preventDefault();exit()};
 search.oninput=find;
 search.onkeydown=e=>{if(e.key==='Enter')page.querySelector('.gHit')?.click()};
 document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&!guide.hidden){e.preventDefault();if(search.value){search.value='';find()}else exit()}
 });
 document.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;
  if(b.hasAttribute('data-guide'))open(+b.dataset.guide);
  if(b.hasAttribute('data-page'))topic(+b.dataset.page);
  if(b.hasAttribute('data-result'))topic(+b.dataset.result,norm(search.value.trim()).split(/\s+/));
  if(!guide.hidden&&!pop.open&&(b.hasAttribute('data-view')||b.id==='updates'||b.id==='admins'||b.id==='thisPC'||b.id==='resume'))exit()
 },true)
})();
