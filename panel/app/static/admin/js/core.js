// RDS-панель, админка: общие помощники: запросы к API с подтверждением 2FA, тосты, время, IP, ОС.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---------------- подтверждение опасных действий кодом 2FA: панель отвечает 403 {detail:{need_elev}} → спросить код → повторить
(()=>{const of=window.fetch.bind(window);let pend=null;
 async function elevate(){if(pend)return pend;pend=(async()=>{for(let k=0;k<3;k++){const c=window.prompt((k?'Неверный код. ':'')+'Подтвердите действие: 6-значный код из приложения-аутентификатора (действует 15 минут)');if(c===null)return false;
   const r=await of('/admin/api/me/elevate',{method:'POST',headers:{'X-RDS':'1','Content-Type':'application/json'},body:JSON.stringify({code:c})});if(r.ok)return true;if(r.status==429){alert('Слишком много попыток, подождите 15 минут');return false}
   if(r.status==409){const d=await r.json().catch(()=>({}));alert(d.detail||'Часы расходятся — введите следующий код');k--}}return false})();
  try{return await pend}finally{pend=null}}
 window.rdsElevate=elevate;
 window.fetch=async(u,o)=>{const r=await of(u,o);if(r.status!=403)return r;let d=null;try{d=await r.clone().json()}catch(_){return r}
  if(!(d&&d.detail&&d.detail.need_elev))return r;if(!await elevate())return new Response(JSON.stringify({detail:'Действие отменено: нужен код 2FA'}),{status:403,headers:{'Content-Type':'application/json'}});return of(u,o)}})();

let DOWN=null;document.addEventListener('mousedown',e=>{DOWN=e.target},true);
const $=s=>document.querySelector(s),H={'X-RDS':'1','Content-Type':'application/json'};let all=[],now=0,SRV={rds:'',key:''};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(t){const e=$('#toast');e.textContent=t;e.style.opacity=1;clearTimeout(e._t);e._t=setTimeout(()=>e.style.opacity=0,1600)}
function ago(ts){const d=Math.max(0,Date.now()/1000-ts);return d<90?'только что':d<3600?Math.round(d/60)+' мин назад':d<86400?Math.round(d/3600)+' ч назад':Math.round(d/86400)+' дн назад'}
// ago: в файле было две версии, действовала вторая (из уведомлений) — оставлена она
async function api(u,o){const r=await fetch(u,o);if(r.status==401){location.reload();throw 0}if(!r.ok)throw new Error(r.status);return r.json()}
let IPM='l';try{IPM=localStorage.getItem('rds_ipm')||'l'}catch(_){}
function ipmUI(){document.querySelectorAll('#ipm button').forEach(b=>b.classList.toggle('on',b.dataset.v==IPM))}ipmUI();
$('#ipm').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;IPM=b.dataset.v;try{localStorage.setItem('rds_ipm',IPM)}catch(_){};ipmUI();draw()});
const isPriv=ip=>/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|f[cd]|fe80)/i.test(ip||'');
function ipCell(x){const ext=x.ext_ip||(x.last_ip&&!isPriv(x.last_ip)?x.last_ip:''),loc=x.local_ip||'';
 const tip='Локальный: '+(loc||'неизвестен — появится после переустановки новым установщиком')+'\nВнешний: '+(ext||'неизвестен')+(x.isp?'\nПровайдер: '+x.isp:'')+(x.last_ip?'\nПоследний запрос с: '+x.last_ip:'');
 const v=IPM=='l'?loc:ext;return `<span title="${esc(tip)}" class="id" style="font-size:13px;font-weight:500">${v?esc(v):'<span class="mut" style="opacity:.6">—</span>'}</span>`+(IPM!='l'&&x.isp?`<div class="mut" style="font-size:11px;line-height:1.2;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(x.isp)}">${esc(x.isp)}</div>`:'')}
const fmt=$('#fmt');try{fmt.checked=(localStorage.getItem('rds_fmt2')??'0')=='1'}catch(_){fmt.checked=false}
fmt.onchange=()=>{try{localStorage.setItem('rds_fmt2',fmt.checked?'1':'0')}catch(_){};toast(fmt.checked?'Спец. формат: ID@rds?key=…':'Обычный ID')};
function addr(i){return fmt.checked&&SRV.rds?i+'@'+SRV.rds+(SRV.key?'?key='+SRV.key:''):i}
const NEW=new Set();let KNOWN=null;
function lsGet(k){try{return localStorage.getItem(k)}catch(_){return null}}function lsSet(k,v){try{localStorage.setItem(k,v)}catch(_){}}
function checkNew(){const ids=all.filter(x=>x.source!='hbbs').map(x=>x.id);
 if(KNOWN===null){const raw=lsGet('rds_known_ids');KNOWN=new Set(raw?JSON.parse(raw):ids);if(!raw)lsSet('rds_known_ids',JSON.stringify([...KNOWN]))}
 const fresh=ids.filter(i=>!KNOWN.has(i)&&!NEW.has(i));fresh.forEach(i=>NEW.add(i));
 if(NEW.size){const list=[...NEW].map(i=>{const x=all.find(y=>y.id==i)||{};return `<b>${esc(x.hostname||i)}</b> <span class="mut">${esc(i)} · ${esc((x.os||'').split(' / ')[0])}${x.username?' · '+esc(x.username):''}</span>`});
  $('#nbT').innerHTML=(NEW.size==1?'Новый клиент: ':'Новые клиенты ('+NEW.size+'): ')+list.join(', ');$('#nb').classList.add('on');
  $('#nbPerm').hidden=!('Notification' in window)||Notification.permission!='default'}
 if(fresh.length){document.title='('+NEW.size+') RDS · устройства';
  if('Notification' in window&&Notification.permission=='granted')fresh.forEach(i=>{const x=all.find(y=>y.id==i)||{};try{new Notification('RDS: новый клиент',{body:(x.hostname||i)+' — ID '+i+(x.os?' · '+x.os.split(' / ')[0]:''),tag:'rds-'+i})}catch(_){}})}}
$('#nbOk').onclick=()=>{NEW.forEach(i=>KNOWN.add(i));lsSet('rds_known_ids',JSON.stringify([...KNOWN]));NEW.clear();$('#nb').classList.remove('on');document.title='RDS · устройства';draw()};
$('#nbPerm').onclick=async()=>{try{await Notification.requestPermission()}catch(_){};$('#nbPerm').hidden=Notification.permission!='default'};
let LATEST='';
let SKEW=0;
function tick(){const t=Date.now()/1000+SKEW;document.querySelectorAll('.cd').forEach(el=>{const left=Math.round(+el.dataset.dl-t);
 el.textContent=left>0?el.dataset.lbl+' через '+Math.floor(left/60)+':'+String(left%60).padStart(2,'0'):el.dataset.done})}
setInterval(tick,1000);
async function load(){const d=await api('/admin/api/devices');all=d.devices;now=d.now;try{fltUi()}catch(_){}SKEW=d.now-Date.now()/1000;LATEST=d.latest||'';if(ADM)checkNew();draw();
 $('#sAll').textContent=all.length;$('#sOn').textContent=all.filter(x=>x.online).length;
 $('#sInst').textContent=all.filter(x=>x.source=='installer').length;$('#sOld').textContent=all.filter(x=>x.source=='hbbs').length}
// «windows / Windows 11 Pro - 11 (28000)» → «Windows 11 Pro (26H1)»; «macos / MacOS 15.8.3» → «macOS 15.8.3 (Sequoia)»; «debian / Linux 13 Debian GNU/Linux» → «Debian 13 (Trixie)»
function fmtOS(o){if(!o)return'';const raw=o.includes(' / ')?o.split(' / ').slice(1).join(' / '):o,fam=o.split(' / ')[0].toLowerCase();
 if(fam.startsWith('windows')||/windows/i.test(raw)){const m=raw.match(/Windows\s*(\d+)\s*([A-Za-z ]*?)\s*-\s*\d+\s*\((\d+)\)/i);
  if(m){let [,v,ed,b]=m;b=+b;if(v=='10'&&b>=22000)v='11';const W10={10240:'1507',10586:'1511',14393:'1607',15063:'1703',16299:'1709',17134:'1803',17763:'1809',18362:'1903',18363:'1909',19041:'2004',19042:'20H2',19043:'21H1',19044:'21H2',19045:'22H2'};
   const W11=[[28000,'26H1'],[26200,'25H2'],[26100,'24H2'],[22631,'23H2'],[22621,'22H2'],[22000,'21H2']];
   const rel=v=='11'?(W11.find(([k])=>b>=k)||[0,''])[1]:v=='10'?(W10[b]||''):({7600:'RTM',7601:'SP1',9200:'',9600:''}[b]??'');return 'Windows '+v+(ed.trim()?' '+ed.trim():'')+(rel?' ('+rel+')':' (сборка '+b+')')}
  return raw.replace(/^Windows/i,'Windows')}
 if(fam.startsWith('mac')||/mac/i.test(raw)){const m=raw.match(/(\d+)(\.\d+)*/);if(!m)return'macOS';const N={11:'Big Sur',12:'Monterey',13:'Ventura',14:'Sonoma',15:'Sequoia',26:'Tahoe'};
  return 'macOS '+m[0]+(N[+m[1]]?' ('+N[+m[1]]+')':'')}
 const D={'9':'Stretch','10':'Buster','11':'Bullseye','12':'Bookworm','13':'Trixie','14':'Forky'},U={'20.04':'Focal','22.04':'Jammy','24.04':'Noble','24.10':'Oracular','25.04':'Plucky','25.10':'Questing','26.04':'Resolute'};
 // «Linux 1.8_x86-64 Astra Linux» — у Astra к версии приписана архитектура (_x86-64), её отбрасываем
 let m=raw.match(/Linux\s+([\d.]+)(?:_\S*)?\s+(Debian|Ubuntu|Linux Mint|Fedora|Arch|Alt|Astra|RED OS|openSUSE|CentOS|Rocky|AlmaLinux)/i);
 if(m){const v=m[1],d=m[2];if(/debian/i.test(d))return 'Debian '+v+(D[v.split('.')[0]]?' ('+D[v.split('.')[0]]+')':'');if(/ubuntu/i.test(d))return 'Ubuntu '+v+(U[v]?' ('+U[v]+')':'');if(/astra/i.test(d))return 'Astra Linux '+v;return d+' '+v}
 return raw||o}
const SEL=new Set();let SHOWN=[];
let SORT={k:'',d:1};try{SORT=JSON.parse(localStorage.getItem('rds_sort'))||SORT}catch(_){}
const SK={ver:x=>vt(x.version).map(n=>String(n).padStart(5,'0')).join('.'),id:x=>+x.id||0,ip:x=>(IPM=='l'?(x.local_ip||''):(x.ext_ip||x.last_ip||'')).split('.').map(n=>n.padStart(3,'0')).join('.'),host:x=>(x.hostname||'').toLowerCase(),os:x=>(x.os||'').toLowerCase()+' '+(x.version||''),
 user:x=>(x.person_ad||x.person||pcUsers(x).main).toLowerCase(),acc:x=>x.source=='hbbs'?3:(x.master?0:(x.master===0?1:2)),grp:x=>((x.groups||[])[0]||'\uffff').toLowerCase(),
 last:x=>x.online?-1e12:-(x.last_seen||x.installed_at||0),note:x=>(x.note||'\uffff').toLowerCase(),inv:x=>(x.invited_name||x.invited_by||(x.invited_via?'\ufff0':'\uffff')).toLowerCase()};
// сортировка по ОС: группами по семейству, щелчок по заголовку меняет, какое идёт первым
// (Windows → Linux → macOS, затем Linux → macOS → Windows, затем macOS → Windows → Linux, затем выключена);
// внутри семейства — по названию (Astra, Debian, Ubuntu; Windows, затем Windows Server), у одного названия — новые версии сверху
const OSFAM=['windows','linux','mac'],OSFAMN={windows:'Windows',linux:'Linux',mac:'macOS'},OSICO={windows:'🪟',linux:'🐧',mac:'🍎',other:'💻'};
// ключ ОС для фильтра: «Windows 11», «Windows Server 2022», «Astra Linux», «Debian», «macOS»
function osKey(x){const f=devPlat(x.os)||'other',n=fmtOS(x.os)||'';let k;
 if(f=='windows'){const m=n.match(/Windows\s+(Server\s+)?\d+(\s+R2)?/i);k=m?m[0].replace(/\s+/g,' '):'Windows'}
 else if(f=='mac')k='macOS';else if(f=='linux')k=(n.replace(/\s*\d.*$/,'').trim()||'Linux');else k=n.replace(/\s*\d.*$/,'').trim()||'Другая';
 return {fam:OSFAM.includes(f)?f:'other',key:k}}
function osPop(th){let p=$('#osPop');if(p&&!p.hidden){p.hidden=true;return}
 if(!p){p=document.createElement('div');p.id='osPop';p.className='pop';document.body.appendChild(p);
  p.addEventListener('change',e=>{const c=e.target;if(c.dataset.fam){const ks=[...p.querySelectorAll('input[data-k][data-f="'+c.dataset.fam+'"]')].map(i=>i.dataset.k);
    FLT.osl=c.checked?[...new Set([...FLT.osl,...ks])]:FLT.osl.filter(k=>!ks.includes(k))}else if(c.dataset.k){FLT.osl=c.checked?[...new Set([...FLT.osl,c.dataset.k])]:FLT.osl.filter(k=>k!=c.dataset.k)}
   fltSave();draw();sortHdr();osPopFill()});
  p.addEventListener('click',e=>{const b=e.target.closest('button[data-o]');if(b){const o=b.dataset.o;SORT=o=='-'?{k:'',d:1}:{k:'os',d:1,o:+o};try{localStorage.setItem('rds_sort',JSON.stringify(SORT))}catch(_){};sortHdr();draw();osPopFill()}
   if(e.target.closest('#osAll')){FLT.osl=[];fltSave();draw();sortHdr();osPopFill()}})}
 osPopFill();const r=th.getBoundingClientRect();p.hidden=false;p.style.top=(r.bottom+window.scrollY+4)+'px';p.style.left=Math.max(8,Math.min(r.left+window.scrollX,window.innerWidth-p.offsetWidth-8))+'px'}
function osPopFill(){const p=$('#osPop');if(!p)return;const m={};all.forEach(x=>{const k=osKey(x);(m[k.fam]=m[k.fam]||{})[k.key]=(m[k.fam][k.key]||0)+1});
 const fams=[...OSFAM,'other'].filter(f=>m[f]),o=SORT.k=='os'?+SORT.o||0:-1;
 p.innerHTML='<div class="popH">Порядок</div><div class="popO">'+[0,1,2].map(i=>`<button data-o="${i}" class="${o==i?'on':''}">${[0,1,2].map(j=>OSICO[OSFAM[(i+j)%3]]).join(' ')} ${OSFAMN[OSFAM[i]]} первой</button>`).join('')+`<button data-o="-" class="${o<0?'on':''}">Без группировки</button></div>`+
  '<div class="popH">Показывать</div>'+fams.map(f=>{const ks=Object.keys(m[f]).sort((a,b)=>b.localeCompare(a,'ru',{numeric:true})),all1=ks.every(k=>FLT.osl.includes(k)),some=ks.some(k=>FLT.osl.includes(k)),cnt=ks.reduce((a,k)=>a+m[f][k],0);
   return `<label class="popF"><input type="checkbox" data-fam="${f}" ${all1?'checked':''} ${some&&!all1?'data-ind="1"':''}><span class="ico">${OSICO[f]}</span><b>${f=='other'?'Другие':OSFAMN[f]}</b><span class="mut">${cnt}</span></label>`+
    ks.map(k=>`<label class="popI"><input type="checkbox" data-f="${f}" data-k="${esc(k)}" ${FLT.osl.includes(k)?'checked':''}>${esc(k)}<span class="mut">${m[f][k]}</span></label>`).join('')}).join('')+
  `<div class="popB"><span class="mut">${FLT.osl.length?'Отмечено: '+FLT.osl.length:'Ничего не отмечено — показаны все'}</span><button id="osAll" ${FLT.osl.length?'':'disabled'}>Показать все</button></div>`;
 p.querySelectorAll('input[data-ind]').forEach(i=>i.indeterminate=true)}
document.addEventListener('click',e=>{const p=$('#osPop');if(p&&!p.hidden&&!p.contains(e.target)&&!e.target.closest('th[data-sort=os]'))p.hidden=true;
 const b=$('#bellPop');if(b&&!b.hidden&&!b.contains(e.target)&&!e.target.closest('#bell'))b.hidden=true});
document.addEventListener('keydown',e=>{if(e.key=='Escape'){const p=$('#osPop'),b=$('#bellPop');if(p)p.hidden=true;if(b)b.hidden=true}});
function sorted(list){if(!SORT.k||!SK[SORT.k])return list;
 if(SORT.k=='os'){const o=+SORT.o||0,rank=x=>{const i=OSFAM.indexOf(devPlat(x.os));return i<0?9:(i-o+3)%3};
  const nm=x=>fmtOS(x.os).replace(/\d.*$/,'').trim(),vr=x=>{const m=fmtOS(x.os).match(/\d.*$/);return m?m[0]:''};
  return [...list].sort((a,b)=>(!!b.fav-!!a.fav)||(rank(a)-rank(b))||nm(a).localeCompare(nm(b),'ru')||vr(b).localeCompare(vr(a),'ru',{numeric:true})||(a.hostname||'').localeCompare(b.hostname||'','ru'))}
 const f=SK[SORT.k];
 return [...list].sort((a,b)=>(!!b.fav-!!a.fav)||((f(a)>f(b)?1:f(a)<f(b)?-1:0)*SORT.d))}
function sortHdr(){document.querySelectorAll('th[data-sort]').forEach(t=>{t.classList.toggle('asc',t.dataset.sort==SORT.k&&SORT.d==1);t.classList.toggle('desc',t.dataset.sort==SORT.k&&SORT.d==-1);
 if(t.dataset.sort=='os'){t.querySelector('.osord')?.remove();const o=+SORT.o||0;
  const ord=[0,1,2].map(i=>OSFAMN[OSFAM[(i+o)%3]]),fl=FLT.osl.length;t.insertAdjacentHTML('beforeend',`<span class="osord mut" style="font-size:11px;font-weight:500">${SORT.k=='os'?' '+ord.join(' → '):''}${fl?` · <span class="osfl">только ${fl}</span>`:''} ▾</span>`);t.title='Щелчок — выбор ОС и порядка'}})}
let ME={username:'',is_admin:false,perms:{}},ADM=false;
const IC={conn:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="M10 17l5-5-5-5"/><path d="M15 12H3"/></svg>',
 lock:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>'};

// ---- 1.0.14: полоса прокрутки широких таблиц у нижнего края экрана.
// Под каждой .tw, которая шире экрана, — .twbar (position:sticky; bottom:0): видна, пока таблица
// на экране, даже если её низ далеко внизу. Прокрутка .twbar и таблицы синхронизирована в обе стороны.
(function(){
 const B=new WeakMap(),ro=window.ResizeObserver?new ResizeObserver(es=>es.forEach(e=>upd(e.target.closest?e.target.closest('.tw'):e.target))):null;
 function upd(tw){const o=tw&&B.get(tw);if(!o)return;const need=tw.scrollWidth>tw.clientWidth+1&&tw.offsetParent!==null;
  const set=(el,k,v)=>{if(el.style[k]!==v)el.style[k]=v};set(o.bar,'display',need?'':'none');if(tw.classList.contains('hasbar')!==need)tw.classList.toggle('hasbar',need);if(!need)return;
  set(o.sp,'width',tw.scrollWidth+'px');set(o.bar,'width',tw.offsetWidth+'px');if(Math.abs(o.bar.scrollLeft-tw.scrollLeft)>1)o.bar.scrollLeft=tw.scrollLeft}
 function attach(tw){if(B.has(tw))return;const bar=document.createElement('div'),sp=document.createElement('div');bar.className='twbar';bar.setAttribute('aria-hidden','true');bar.appendChild(sp);tw.after(bar);
  B.set(tw,{bar,sp});
  bar.addEventListener('scroll',()=>{if(Math.abs(tw.scrollLeft-bar.scrollLeft)>1)tw.scrollLeft=bar.scrollLeft},{passive:true});
  tw.addEventListener('scroll',()=>{if(Math.abs(bar.scrollLeft-tw.scrollLeft)>1)bar.scrollLeft=tw.scrollLeft},{passive:true});
  if(ro){ro.observe(tw);if(tw.firstElementChild)ro.observe(tw.firstElementChild)}upd(tw)}
 let q=0;function scan(){q=0;document.querySelectorAll('.tw').forEach(tw=>{if(!B.has(tw))attach(tw);else{const o=B.get(tw);if(o.bar.previousElementSibling!==tw)tw.after(o.bar);upd(tw)}})}
 const later=()=>{if(!q)q=requestAnimationFrame(scan)};
 new MutationObserver(later).observe(document.body,{childList:true,subtree:true});   // показ/скрытие вкладок ловит ResizeObserver
 addEventListener('resize',later);later()})();

// сколько осталось: по скорости (done из total за sec секунд) или по оценке; «≈» — оценка
function etaTxt(sec,approx){if(sec==null||sec<0||!isFinite(sec))return '';sec=Math.round(sec);const a=approx?'≈ ':'';if(sec<60)return a+'меньше минуты';const m=Math.round(sec/60);return a+(m>=60?Math.floor(m/60)+' ч '+(m%60?m%60+' мин':''):m+' мин')}
function etaRate(done,total,sec){return done>0&&total>done&&sec>3?sec*(total-done)/done:(total&&done>=total?0:-1)}
function spdTxt(done,sec){return sec>1&&done>0?sfSizeG(done/sec)+'/с':''}
function sfSizeG(b){const u=['Б','КБ','МБ','ГБ','ТБ'];let i=0;while(b>=1024&&i<4){b/=1024;i++}return (i?b.toFixed(b<10?1:0):b)+' '+u[i]}
