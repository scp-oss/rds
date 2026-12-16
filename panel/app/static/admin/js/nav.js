// RDS-панель, админка: меню, подстраницы и история навигации.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// порядок пунктов меню: перетаскивание внутри своего блока, хранится в браузере
function navOrderApply(){let o={};try{o=JSON.parse(localStorage.getItem('rds_navorder')||'{}')}catch(e){}
 document.querySelectorAll('#nav .ng').forEach(g=>{const want=o[g.dataset.g]||[],bs=[...g.querySelectorAll('button')],pos=b=>{const i=want.indexOf(b.dataset.tab);return i<0?1e3+bs.indexOf(b):i};bs.sort((a,b)=>pos(a)-pos(b)).forEach(b=>g.appendChild(b))})}
function navOrderSave(){const o={};document.querySelectorAll('#nav .ng').forEach(g=>o[g.dataset.g]=[...g.querySelectorAll('button')].map(b=>b.dataset.tab));try{localStorage.setItem('rds_navorder',JSON.stringify(o))}catch(e){}}
let navDrag=null;
document.querySelectorAll('#nav .ng button').forEach(b=>{b.draggable=true;
 b.addEventListener('dragstart',e=>{navDrag=b;b.classList.add('drg');try{e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',b.dataset.tab)}catch(_){}});
 b.addEventListener('dragend',()=>{b.classList.remove('drg');if(navDrag){navDrag=null;navOrderSave()}});
 b.addEventListener('dragover',e=>{if(!navDrag||navDrag===b||navDrag.parentNode!==b.parentNode)return;e.preventDefault();const r=b.getBoundingClientRect(),after=e.clientY>r.top+r.height/2;b.parentNode.insertBefore(navDrag,after?b.nextSibling:b)});
 b.addEventListener('drop',e=>e.preventDefault())});
navOrderApply();
const PANES={alogBtn:'alogm',apitBtn:'apitm',tfaBtn:'tfam',mypwBtn:'mypwm',clogBtn:'clogm',minvBtn:'minvm',gpBtn:'gpm'};
for(const b in PANES){const m=$('#'+PANES[b]);m.classList.add('pane');const d=m.querySelector('[aria-modal]');if(d)d.removeAttribute('aria-modal');$('#col>main').appendChild(m)}
// Окна, открываемые из разделов, — подстраницы рабочей области: путь «Раздел › название» в шапке,
// назад/вперёд — история. Короткие подтверждения (выключение, обновление данных) и подключение — окнами.
const SUBP={um:1,dpm:1,vlm:1,adm:1,hwm:m=>!m.querySelector('#pwGo,#updGo')};let SUBOPEN='';
function subTitle(m){const h=m.querySelector('h3');return h?h.textContent.replace(/\s+/g,' ').trim():''}
function subEnter(m){const id=m.id;if(SUBOPEN&&SUBOPEN!=id){const o=$('#'+SUBOPEN);SUBOPEN='';o.classList.remove('on','pane','sub')}
 SUBOPEN=id;m.classList.add('pane','sub');if(m.parentNode!==$('#col>main'))$('#col>main').appendChild(m);
 for(const k in TABS){const el=$('#'+TABS[k]);if(el)el.hidden=true}$('#q').style.display='none';$('#hdrOs').hidden=true;crumbSet(subTitle(m));const on=document.querySelector('.tabs.main button.on');
 navPush({tab:on?on.dataset.tab:'',pg:id});window.scrollTo(0,0)}
function subExit(m){if(SUBOPEN!=m.id)return;SUBOPEN='';m.classList.remove('pane','sub');crumbSet('');
 const on=document.querySelector('.tabs.main button.on'),el=on&&$('#'+TABS[on.dataset.tab]);if(el)el.hidden=false;if(on){$('#q').style.display=on.dataset.tab=='dev'?'':'none';$('#hdrOs').hidden=on.dataset.tab!='sw'}
 const st=history.state||{};if(st.pg==m.id&&NAVLOCK===false)history.back()}
for(const id in SUBP){const m=$('#'+id);if(!m)continue;
 new MutationObserver(()=>{const open=m.classList.contains('on');const f=SUBP[id];
  if(open&&SUBOPEN!=id&&(f===1||f(m)))subEnter(m);else if(!open&&SUBOPEN==id)subExit(m)}).observe(m,{attributes:true,attributeFilter:['class']});
 new MutationObserver(()=>{if(SUBOPEN==id){const t=subTitle(m);if(t)$('#crumbG').textContent=t}}).observe(m,{childList:true,subtree:true})}
function paneOff(){document.querySelectorAll('.mb.pane').forEach(m=>m.classList.remove('on'));document.querySelectorAll('.nav2 button').forEach(x=>x.classList.remove('on'))}
document.querySelectorAll('.nav2 button').forEach(b=>b.addEventListener('click',()=>{if(!PANES[b.id])return;if(typeof gmHide=='function')gmHide();paneOff();navPush({tab:'',pane:b.id});for(const k in TABS){const el=$('#'+TABS[k]);if(el)el.hidden=true}
 document.querySelectorAll('.tabs.main button').forEach(x=>x.classList.remove('on'));b.classList.add('on');const t=b.title||b.textContent.trim();$('#ttl').textContent=t;document.title='RDS · '+t.toLowerCase();$('#q').style.display='none';$('#hdrOs').hidden=true}));
$('#navReset').onclick=()=>{try{localStorage.removeItem('rds_navorder')}catch(e){}const def={sec:['dev','usr','grp','sw','rep','soft','ad','sInst'],set:['role','sView','sConn','sAgent','sDict','sJobs','sBk','sPwr']};document.querySelectorAll('#nav .ng').forEach(g=>(def[g.dataset.g]||[]).forEach(t=>{const b=g.querySelector('[data-tab="'+t+'"]');if(b)g.appendChild(b)}));toast('Порядок меню сброшен')};
$('#menuBtn').onclick=e=>{e.stopPropagation();if(MQS.matches)sideOpen(!$('#side').classList.contains('on'));else miniSet(!$('#app').classList.contains('mini'))};$('#scrim').onclick=sideClose;
document.addEventListener('keydown',e=>{if(e.key=='Escape')sideClose()});

// ---- История навигации: стрелки в шапке и кнопки браузера (разделы и состав группы) ----
var NAVI=0,NAVMAX=0,NAVLOCK=true,NAVPREV='';
function navKey(s){return [s&&s.tab,s&&s.g,s&&s.pg,s&&s.pane].map(v=>v||'').join('/')}
function navBtns(){$('#hBack').disabled=NAVI<=0;$('#hFwd').disabled=NAVI>=NAVMAX}
function navPush(st){if(NAVLOCK!==false)return;const cur=history.state;if(cur&&navKey(cur)==navKey(st))return;
 NAVPREV=cur&&!cur.g&&!cur.pg&&!cur.pane?cur.tab:'';NAVI++;NAVMAX=NAVI;try{sessionStorage.setItem('rds_navmax',NAVMAX)}catch(e){}history.pushState({tab:st.tab||'',g:st.g||'',pg:st.pg||'',pane:st.pane||'',i:NAVI,prev:NAVPREV},'');navBtns()}
function navApply(s){NAVLOCK=true;try{
 if(s.pane){const p=$('#'+s.pane);if(p&&!p.classList.contains('on'))p.click();return}
 const b=document.querySelector('.tabs.main button[data-tab="'+s.tab+'"]');
 if(b&&(!b.classList.contains('on')||!s.g&&!$('#gm').hidden||SUBOPEN&&SUBOPEN!=s.pg||document.querySelector('.nav2 button.on')))b.click();
 if(s.g&&s.tab=='grp')openGm(s.g,true);else gmHide();
 if(s.pg&&SUBOPEN!=s.pg){const m=$('#'+s.pg);if(m&&m.innerHTML.trim())m.classList.add('on')}   // вперёд — последнее содержимое подстраницы
}finally{NAVLOCK=false}}
window.addEventListener('popstate',e=>{const s=e.state;if(!s||!(s.tab||s.pane))return;NAVI=s.i||0;NAVPREV=s.prev||'';navApply(s);navBtns()});
$('#hBack').onclick=()=>history.back();$('#hFwd').onclick=()=>history.forward();
(function(){const s=history.state;let mx=0;try{mx=+sessionStorage.getItem('rds_navmax')||0}catch(e){}
 if(s&&(s.tab||s.pane)&&s.i!=null&&!s.pg){NAVI=s.i;NAVMAX=Math.max(mx,NAVI);NAVPREV=s.prev||'';navApply(s)}
 else{const on=document.querySelector('.tabs.main button.on');history.replaceState({tab:on?on.dataset.tab:'dev',g:'',i:0,prev:''},'');NAVI=0;NAVMAX=0}
 NAVLOCK=false;navBtns()})();
