// RDS-панель, админка: вкладка «Устройства»: таблица, столбцы, фильтры, поиск, CSV.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// пользователи ПК: кто запустил установщик RustDesk (основной) + учётки с ПК + кто вошёл сейчас
function pcUsers(x){const strip=v=>String(v||'').split('\\').pop().trim();const logged=strip(x.logged_user);
 const seen=new Set(),list=[];[strip(x.inst_user||x.username),...String(x.pc_users||'').split(/[;,]\s*/).map(strip),logged,strip(x.username)].forEach(n=>{if(n&&!seen.has(n.toLowerCase())){seen.add(n.toLowerCase());list.push(n)}});
 return {main:list[0]||'',logged,list}}   // основной — кто ставил RustDesk; если неизвестен — первая учётка ПК
function userCell(x){if(x.source=='hbbs')return '<span class="mut">—</span>';const u=pcUsers(x),others=u.list.filter(n=>n.toLowerCase()!=u.main.toLowerCase());
 const name=x.person_ad||x.person||'',more=others.length?`<button class="more" data-c="users" data-id="${esc(x.id)}" title="Все пользователи этого ПК">+${others.length}</button>`:'';
 const edit=CAN('edit')&&!x.domain?`<button class="pen" data-c="person" data-id="${esc(x.id)}" title="${name?'Изменить':'Указать'} имя и фамилию">✏️</button>`:'';
 const ad=x.domain?`<span class="chip" title="ПК в домене ${esc(x.domain)}${x.person_ad?' — имя из каталога':' — имя появится из AD/FreeIPA, если панель введена в этот домен'}">${esc(x.domain)}</span>`:'';
 const login=u.main?esc(u.main):'<span class="mut">—</span>';
 return name?`<div class="ucell"><b style="font-weight:600">${esc(name)}</b>${edit}</div><div class="ucell mut">${login}${ad}${more}</div>`
  :`<span class="ucell">${login}${ad}${more}${edit}</span>`}
function grpChips(g){return (g||[]).map(v=>`<span class="chip">${esc(v)}</span>`).join('')||'<span class="mut">—</span>'}
function accCell(x){return x.source=='hbbs'?'<span class="chip w">старый клиент — переустановить</span>':(x.master?'<span class="chip">мастер-пароль</span>':(x.master===0&&x.want_master===1?'<span class="chip w" title="Скачан вариант с постоянным паролем, но RustDesk его не принял — переустановите текущим установщиком">пароль не установился</span>':(x.master===0?'<span class="chip">одноразовый</span>':'<span class="chip">неизвестно</span>')))}
function connCell(x){if(x.source=='hbbs')return '';const id=esc(x.id),P=ME.perms||{};let h='';
 if(P.connect)h+=`<button class="cn" data-c="go" data-id="${id}" data-pw="${x.has_password&&P.password?1:0}" title="Подключиться в RustDesk${x.has_password&&P.password?' (с паролем)':P.direct?'':' без пароля — пользователь ПК примет запрос'}">${IC.conn}</button>`;
 if(P.password&&x.has_password)h+=`<button class="lk" data-c="pw" data-id="${id}" title="Скопировать пароль RustDesk">${IC.lock}</button>`;
 return h?`<span class="pw">${h}</span>`:'<span class="mut">—</span>'}
SK.loc=x=>(x.location||'').toLowerCase();SK.phone=x=>(x.phone||'').toLowerCase();
function fldCell(x,k){if(x.source=='hbbs')return '';const v=x[k]||'',t={location:'Локация',phone:'Телефон'}[k];
 return CAN('edit')?`<button class="fpick" data-c="fld" data-k="${k}" data-id="${esc(x.id)}" title="${t}: выбрать из справочника или вписать новое">${v?esc(v):'<span class="mut">—</span>'} <span class="mut">✏️</span></button>`:(esc(v)||'<span class="mut">—</span>')}
const COLS=[
 {k:'id',t:'ID',s:'id',cls:'idc',r:x=>`${x.source!='hbbs'?`<button class="star ${x.fav?'on':''}" data-c="fav" data-id="${esc(x.id)}" data-on="${x.fav?1:0}" title="${x.fav?'Убрать из избранного':'В избранное (наверх списка и метка «⭐ Избранное» в RustDesk)'}">${x.fav?'★':'☆'}</button>`:''}<span class="id cp" data-copy="${esc(x.id)}" title="Скопировать адрес для RustDesk: ID@сервер?key=…">${esc(x.id)}</span>${NEW.has(x.id)?'<span class="newb">новый</span>':''}`},
 {k:'host',t:'Компьютер',s:'host',r:x=>esc(x.hostname)||'<span class="mut">—</span>'},
 {k:'user',t:'Пользователь',s:'user',r:userCell},
 {k:'loc',t:'Локация',s:'loc',r:x=>fldCell(x,'location')},
 {k:'phone',t:'Телефон',s:'phone',r:x=>fldCell(x,'phone')},
 {k:'ip',t:'IP',s:'ip',cls:'ipc',r:x=>ipCell(x)},
 {k:'os',t:'ОС',s:'os',cls:'osi',tt:x=>fmtOS(x.os)||x.os||'',r:x=>osIcon(x.os)},
 {k:'ver',t:'ПО',s:'ver',cls:'swc',r:x=>(CAN('update')||CAN('hw'))?swCell(x):(x.source=='hbbs'?'<span class="mut">—</span>':`<span class="v"><abbr title="RustDesk Client" style="text-decoration:none;cursor:help">RDC</abbr> ${esc(x.version||'?')}</span>`)},
 {k:'hw',t:'Железо',vis:()=>CAN('hw'),r:x=>x.source!='hbbs'?`<button class="hwb" data-c="hw" data-id="${esc(x.id)}" title="Железо, сеть, принтеры, пользователи">Hardware${x.hw_changed?' <span class="chip w" title="Железо менялось за последние 14 дней">изменено</span>':''}</button>`:''},
 {k:'acc',t:'Доступ',s:'acc',r:accCell},
 {k:'grp',t:'Группа',s:'grp',r:x=>x.source=='hbbs'?'':(CAN('groups')?`<button class="gpick" data-c="dgrp" data-id="${esc(x.id)}" title="Выбрать группы компьютера (можно несколько)">${grpChips(x.groups)}<span class="ar">▾</span></button>`:grpChips(x.groups))+(x.owner?`<div class="mut">👤 ${esc(x.owner)}</div>`:'')},
 {k:'last',t:'Последний раз',s:'last',r:x=>x.online?'<span class="dot on"></span>в сети':'<span class="dot"></span>'+ago(x.last_seen||x.installed_at)+(x.source=='hbbs'&&x.created_at?'<div class="mut">с '+esc(x.created_at.slice(0,10))+'</div>':'')},
 {k:'note',t:'Заметка',s:'note',r:x=>CAN('edit')?`<input class="note" data-id="${esc(x.id)}" value="${esc(x.note)}" placeholder="—">`:(esc(x.note)||'<span class="mut">—</span>')},
 {k:'ctl',t:'Управление',vis:()=>CAN('power'),r:x=>pwCell(x)},
 {k:'conn',t:'Подключение',vis:()=>!!(ME.perms&&(ME.perms.connect||ME.perms.password)),r:connCell},
];
// 1.0.13: кто пригласил ПК (личный код/ссылка); «общая ссылка» — ссылка rd01/#группа или код группы до 1.0.13
function invCell(x){if(x.source=='hbbs')return '';const w=x.invited_at?' · '+new Date(x.invited_at*1000).toLocaleString('ru-RU'):'';
 if(x.invited_by)return `<span title="Личный код ${esc(x.invited_via||'')}${w}">${esc(x.invited_name||x.invited_by)}</span>${x.invited_name&&x.invited_name!=x.invited_by?'<div class="mut">'+esc(x.invited_by)+'</div>':''}`;
 if(x.invited_via)return `<span class="mut" title="Установлен по общей ссылке или коду группы ${esc(x.invited_via)} — кто пригласил, не известно${w}">общая ссылка</span>`;return '<span class="mut">—</span>'}
COLS.splice(COLS.findIndex(c=>c.k=='grp')+1,0,{k:'inv',t:'Пригласил',s:'inv',r:invCell});
const DEFORD=COLS.map(c=>c.k);
function loadOrder(){let o=[];try{o=JSON.parse(lsGet('rds_cols')||'[]')}catch(_){}o=o.filter(k=>DEFORD.includes(k));
 DEFORD.forEach((k,i)=>{if(!o.includes(k))o.splice(Math.min(i,o.length),0,k)});return o}   // новые столбцы встают на своё место по умолчанию
let ORDER=loadOrder();
let HIDE=[];try{HIDE=JSON.parse(localStorage.getItem('rds_hidecols')||'[]')}catch(_){}if(!Array.isArray(HIDE))HIDE=[];
function visCols(){return ORDER.map(k=>COLS.find(c=>c.k==k)).filter(c=>c&&(!c.vis||c.vis())&&!HIDE.includes(c.k))}
// ---- скрытие столбцов «Устройств»
$('#colPick').onclick=e=>{const old=document.getElementById('colPop');if(old){old.remove();return}
 const p=document.createElement('div');p.id='colPop';p.className='pop';
 const items=ORDER.map(k=>COLS.find(c=>c.k==k)).filter(c=>c&&(!c.vis||c.vis()));
 p.innerHTML='<div class="popH">Столбцы</div>'+items.map(c=>`<label class="popF"><input type="checkbox" data-hk="${c.k}"${HIDE.includes(c.k)?'':' checked'}>${esc(c.t)}</label>`).join('')+
  '<div class="popB"><button type="button" id="colAll">Показать все</button><span class="mut">запоминается</span></div>';
 document.body.appendChild(p);const r=e.target.getBoundingClientRect();p.style.position='fixed';p.style.left=Math.max(8,Math.min(r.left,innerWidth-280))+'px';p.style.top=Math.min(r.bottom+4,innerHeight-60)+'px';p.style.maxHeight=(innerHeight-r.bottom-16)+'px';p.style.overflow='auto';
 const save=()=>{try{localStorage.setItem('rds_hidecols',JSON.stringify(HIDE))}catch(_){}drawHead();draw()};
 p.addEventListener('change',ev=>{const k=ev.target.dataset.hk;if(!k)return;HIDE=ev.target.checked?HIDE.filter(x=>x!=k):[...new Set([...HIDE,k])];save()});
 p.querySelector('#colAll').onclick=()=>{HIDE=[];p.querySelectorAll('input[data-hk]').forEach(i=>i.checked=true);save()};
 const out=ev=>{if(!p.contains(ev.target)&&ev.target!==e.target){p.remove();document.removeEventListener('mousedown',out,true)}};setTimeout(()=>document.addEventListener('mousedown',out,true),0)};
function drawHead(){$('#thr').innerHTML=(SELOK()?'<th class="ck"><input type="checkbox" id="selAll" title="Выбрать все (с учётом поиска)"></th>':'')+
 visCols().map(c=>`<th draggable="true" data-k="${c.k}"${c.s?` data-sort="${c.s}"`:''} title="Перетащите, чтобы поменять столбцы местами${c.s?' · клик — сортировка':''}">${c.t}</th>`).join('');
 sortHdr();const sa=$('#selAll');if(sa)sa.onchange=e=>{SHOWN.forEach(i=>e.target.checked?SEL.add(i):SEL.delete(i));draw()}}
$('#thr').addEventListener('click',e=>{const t=e.target.closest('th[data-sort]');if(!t)return;const k=t.dataset.sort;
 if(k=='os'){osPop(t);return}
 if(SORT.k!=k)SORT={k,d:1};else if(SORT.d==1)SORT.d=-1;else SORT={k:'',d:1};
 try{localStorage.setItem('rds_sort',JSON.stringify(SORT))}catch(_){};sortHdr();draw()});
let DK=null;const thClr=()=>document.querySelectorAll('#thr th').forEach(t=>t.classList.remove('dropl','dropr','dragging'));
$('#thr').addEventListener('dragstart',e=>{const t=e.target.closest('th[data-k]');if(!t)return;DK=t.dataset.k;t.classList.add('dragging');e.dataTransfer.effectAllowed='move';try{e.dataTransfer.setData('text/plain',DK)}catch(_){}});
$('#thr').addEventListener('dragover',e=>{const t=e.target.closest('th[data-k]');if(!t||!DK)return;e.preventDefault();const r=t.getBoundingClientRect(),right=e.clientX>r.left+r.width/2;
 document.querySelectorAll('#thr th').forEach(x=>{if(x!=t)x.classList.remove('dropl','dropr')});t.classList.toggle('dropl',!right);t.classList.toggle('dropr',right)});
$('#thr').addEventListener('drop',e=>{const t=e.target.closest('th[data-k]');if(!t||!DK)return;e.preventDefault();const to=t.dataset.k,right=t.classList.contains('dropr');thClr();
 if(to==DK){DK=null;return}ORDER=ORDER.filter(k=>k!=DK);let i=ORDER.indexOf(to)+(right?1:0);ORDER.splice(i,0,DK);DK=null;lsSet('rds_cols',JSON.stringify(ORDER));drawHead();draw()});
$('#thr').addEventListener('dragend',()=>{DK=null;thClr()});
$('#colReset').onclick=()=>{ORDER=[...DEFORD];lsSet('rds_cols',JSON.stringify(ORDER));drawHead();draw();toast('Порядок столбцов сброшен')};

// ---- фильтры вкладки «Устройства» (запоминаются в браузере)
let FLT={os:'',osl:[],st:'',days:30,grp:'',loc:'',ag:'',act:'',sw:''},SWIDS=null;try{Object.assign(FLT,JSON.parse(localStorage.getItem('rds_flt')||'{}'))}catch(e){}if(!Array.isArray(FLT.osl))FLT.osl=[];
function fltMatch(x){const t=now||Date.now()/1000,ls=+x.last_seen||0;
 if(FLT.os&&devPlat(x.os)!=FLT.os)return false;if(FLT.osl.length&&!FLT.osl.includes(osKey(x).key))return false;
 if(FLT.st=='on'&&!x.online)return false;if(FLT.st=='off'&&x.online)return false;if(FLT.st=='old'&&(x.online||ls>t-(+FLT.days||30)*86400))return false;
 if(FLT.grp=='-'&&(x.groups||[]).length)return false;if(FLT.grp&&FLT.grp!='-'&&!(x.groups||[]).includes(FLT.grp))return false;
 if(FLT.loc=='-'&&x.location)return false;if(FLT.loc&&FLT.loc!='-'&&(x.location||'')!=FLT.loc)return false;
 if(FLT.ag=='unbound'&&(x.agent_bound||x.source=='hbbs'))return false;if(FLT.ag=='old'&&(x.agent_ok||x.source=='hbbs'))return false;if(FLT.ag=='nohw'&&x.has_hw)return false;if(FLT.ag=='addr'&&!x.old_addr)return false;if(FLT.st=='pend'&&!x.pending)return false;
 const a=String(x.activation||''),o=String(x.office||''),od=String(x.office_detail||'');
 if(FLT.act=='winno'&&!(a&&!/^Активирована/.test(a)))return false;if(FLT.act=='offno'&&!(o&&!/· Активирован/.test(o)))return false;if(FLT.act=='kms'&&!/KMS/.test(a+' '+o+' '+od))return false;
 if(FLT.sw.length>=2&&SWIDS&&!SWIDS.has(x.id))return false;return true}
function fltCount(n){const any=Object.entries(FLT).some(([k,v])=>k!='days'&&(Array.isArray(v)?v.length:v));$('#fCnt').textContent=any?`показано ${n} из ${all.length}`:'';
 ['fOs','fSt','fGrp','fLoc','fAg','fAct','fSw'].forEach(id=>{const el=$('#'+id);if(el)el.classList.toggle('on',!!el.value)});$('#fClr').hidden=!any}
function fltUi(){const gs=[...new Set(all.flatMap(x=>x.groups||[]))].sort((a,b)=>a.localeCompare(b,'ru'));const sel=$('#fGrp'),cur=FLT.grp;
 sel.innerHTML='<option value="">Все группы</option><option value="-">Без группы</option>'+gs.map(g=>`<option value="${esc(g)}">${esc(g)}</option>`).join('');sel.value=cur;
 {const ls=[...new Set([...(DICTS.location||[]),...all.map(x=>x.location||'').filter(Boolean)])].sort((a,b)=>a.localeCompare(b,'ru')),fl=$('#fLoc');
  fl.innerHTML='<option value="">Любая локация</option><option value="-">Без локации</option>'+ls.map(g=>`<option value="${esc(g)}">${esc(g)}</option>`).join('');fl.value=FLT.loc||''}
 $('#fOs').value=FLT.os;$('#fSt').value=FLT.st;$('#fDays').value=FLT.days;$('#fDaysW').hidden=FLT.st!='old';$('#fAg').value=FLT.ag;$('#fAct').value=FLT.act;if(document.activeElement!==$('#fSw'))$('#fSw').value=FLT.sw}
function fltSave(){try{localStorage.setItem('rds_flt',JSON.stringify(FLT))}catch(e){}}
let SWT=null;async function swIds(){if(FLT.sw.length<2){SWIDS=null;draw();return}try{const d=await api('/admin/api/devices/with-software?q='+encodeURIComponent(FLT.sw));SWIDS=new Set(d.ids)}catch(_){SWIDS=new Set()}draw()}
['fOs','fSt','fGrp','fLoc','fAg','fAct'].forEach(id=>$('#'+id).addEventListener('change',e=>{FLT[{fOs:'os',fSt:'st',fGrp:'grp',fLoc:'loc',fAg:'ag',fAct:'act'}[id]]=e.target.value;$('#fDaysW').hidden=FLT.st!='old';fltSave();draw()}));
$('#fDays').addEventListener('change',e=>{FLT.days=Math.max(1,+e.target.value||30);fltSave();draw()});
$('#fSw').addEventListener('input',e=>{FLT.sw=e.target.value.trim();fltSave();clearTimeout(SWT);SWT=setTimeout(swIds,400)});
$('#fClr').onclick=()=>{FLT={os:'',osl:[],st:'',days:30,grp:'',loc:'',ag:'',act:'',sw:''};SWIDS=null;fltSave();fltUi();draw()};
// выгрузка показанных ПК в CSV (право «export»): разделитель «;» и BOM — Excel открывает сразу
$('#csvBtn').onclick=()=>{const SS=new Set(SHOWN),L=all.filter(x=>SS.has(x.id)),q=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
 const H=['ID','Имя ПК','ОС','В сети','Последний раз','Пользователь ПК','Имя и фамилия','Группы','Пользователь панели','IP внешний','IP локальный','MAC','Процессор','Активация Windows','Office','Локация','Телефон','Заметка'];
 const rows=L.map(x=>[x.id,x.hostname,fmtOS(x.os),x.online?'да':'нет',x.last_seen?new Date(x.last_seen*1000).toLocaleString('ru-RU'):'',pcUsers(x).main||x.username||'',x.person_ad||x.person||'',(x.groups||[]).join(', '),x.owner_name||x.owner||'',x.ext_ip||'',x.local_ip||'',x.mac||'',x.cpu||'',x.activation||'',x.office||'',x.location||'',x.phone||'',x.note||'']);
 const b=new Blob(['\ufeff'+[H,...rows].map(r=>r.map(q).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'}),a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download='rds-pk-'+new Date().toISOString().slice(0,10)+'.csv';document.body.appendChild(a);a.click();a.remove();toast('Выгружено ПК: '+rows.length)};
// поиск: phrase=true — вся фраза целиком («windows 11»), иначе — все слова где угодно (draw: сначала фраза, если ничего — слова)
function rowMatch(x,q,phrase){if(!q)return true;const N=s=>String(s||'').toLowerCase().replace(/ё/g,'е');
 let ou='';try{if(x.owner)ou=((USERS||[]).find(u=>u.username==x.owner)||{}).display_name||''}catch(e){}
 const t=N([x.id,x.hostname,x.username,x.inst_user,x.pc_users,x.logged_user,x.note,x.last_ip,x.local_ip,x.ext_ip,x.isp,(x.groups||[]).join(' '),x.owner,ou,x.owner_name,x.invited_by,x.invited_name,x.person,x.person_ad,x.domain,x.kq,x.location,x.phone,
  x.os,fmtOS(x.os),{windows:'Windows',linux:'Linux',mac:'macOS mac'}[devPlat(x.os)]||'',x.mac,String(x.mac||'').replace(/[:-]/g,''),x.cpu,x.board,x.version,x.office].join(' '));
 // ключ/код продукта можно вводить с дефисами и без (kq содержит оба вида)
 const has=w=>t.includes(w)||(w.includes('-')&&t.includes(w.replace(/-/g,'')));
 if(phrase){const p=N(q).replace(/\s+/g,' ');return p.includes(' ')&&has(p)}
 return N(q).split(/\s+/).filter(Boolean).every(has)}
let GV='l',GCOL=new Set();try{if(localStorage.getItem('rds_gview')=='g')GV='g';GCOL=new Set(JSON.parse(localStorage.getItem('rds_gcol')||'[]'))}catch(e){}
function gvSave(){try{localStorage.setItem('rds_gview',GV);localStorage.setItem('rds_gcol',JSON.stringify([...GCOL]))}catch(e){}}
let LIM=500;const MORE=(n,all,cols)=>`<tr class="more"><td colspan="${cols}"><button type="button" class="btn sm moreb">Показать ещё ${Math.min(500,all-n)}</button> <span class="mut">показано ${n} из ${all}</span></td></tr>`;
function draw(){const q=$('#q').value.trim().toLowerCase(),cols=visCols();
 let L=q.includes(' ')?sorted(all).filter(x=>rowMatch(x,q,true)):[];if(!L.length)L=sorted(all).filter(x=>rowMatch(x,q));
 L=L.filter(fltMatch);fltCount(L.length);SHOWN=L.map(x=>x.id);const R=x=>`<tr class="${NEW.has(x.id)?'new':''} ${SEL.has(x.id)?'selr':''}">${SELOK()?`<td class="ck"><input type="checkbox" class="sel" value="${esc(x.id)}" ${SEL.has(x.id)?'checked':''} aria-label="Выбрать ${esc(x.id)}"></td>`:''}${
  cols.map(c=>`<td${c.cls?` class="${c.cls}"`:''}${c.tt?` title="${esc(c.tt(x))}"`:''}>${c.r(x)}</td>`).join('')}</tr>`;
 document.querySelectorAll('#gv button').forEach(b=>b.classList.toggle('on',b.dataset.v==GV));$('#gvAll').hidden=GV!='g';
 let h='';if(GV=='g'&&L.length){const m=new Map();L.forEach(x=>{const gs=(x.groups&&x.groups.length)?x.groups:[''];gs.forEach(g=>{if(!m.has(g))m.set(g,[]);m.get(g).push(x)})});
  const n=cols.length+(SELOK()?1:0),names=[...m.keys()].sort((a,b)=>!a?1:!b?-1:a.localeCompare(b,'ru'));
  h=names.map(g=>{const xs=m.get(g),on=xs.filter(x=>x.online).length,c=GCOL.has(g)&&!q;
   return `<tr class="grow"><td colspan="${n}"><button type="button" class="gtog" data-g="${esc(g)}" aria-expanded="${!c}"><span class="ar">${c?'▸':'▾'}</span><b>${g?esc(g):'Без группы'}</b><span class="mut">${xs.length} · в сети ${on}</span></button></td></tr>`+(c?'':xs.slice(0,LIM).map(R).join('')+(xs.length>LIM?MORE(LIM,xs.length,n):''))}).join('')}
 else h=L.slice(0,LIM).map(R).join('')+(L.length>LIM?MORE(LIM,L.length,cols.length+(SELOK()?1:0)):'');
 $('#tb').onclick=e=>{if(e.target.closest('.moreb')){LIM+=500;draw()}};$('#tb').innerHTML=h||`<tr><td colspan="${cols.length+1}" class="mut">Пока нет устройств</td></tr>`;bulkUi();tick()}
$('#gv').onclick=e=>{const b=e.target.closest('button');if(!b)return;GV=b.dataset.v;gvSave();draw()};
$('#gvAll').onclick=e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.a=='1')GCOL.clear();else all.forEach(x=>{const gs=(x.groups&&x.groups.length)?x.groups:[''];gs.forEach(g=>GCOL.add(g))});gvSave();draw()};
$('#tb').addEventListener('click',e=>{const b=e.target.closest('.gtog');if(!b)return;e.stopPropagation();const g=b.dataset.g;GCOL.has(g)?GCOL.delete(g):GCOL.add(g);gvSave();draw()},true);
$('#tb').addEventListener('change',e=>{const t=e.target;if(t.classList.contains('sel'))document.querySelectorAll('#tb input.sel').forEach(o=>{if(o!==t&&o.value==t.value){o.checked=t.checked;o.closest('tr').classList.toggle('selr',t.checked)}})});
function openUpop(btn,x){const u=pcUsers(x),p=$('#upop'),r=btn.getBoundingClientRect();
 p.innerHTML=`<div class="gh">Пользователи ${esc(x.hostname||x.id)}</div>`+u.list.map(n=>`<div class="ur"><span>${esc(n)}</span>${n.toLowerCase()==u.main.toLowerCase()?'<span class="chip">установил RustDesk</span>':''}${u.logged&&n.toLowerCase()==u.logged.toLowerCase()?`<span class="chip">${x.online?'сейчас вошёл':'входил последним'}</span>`:''}</div>`).join('');
 p.classList.add('on');const w=p.offsetWidth,h=p.offsetHeight;let left=Math.min(r.left,innerWidth-w-8),top=r.bottom+4;if(top+h>innerHeight-8)top=Math.max(8,r.top-h-4);p.style.left=Math.max(8,left)+'px';p.style.top=top+'px'}
document.addEventListener('mousedown',e=>{const p=$('#upop');if(p.classList.contains('on')&&!p.contains(e.target)&&!e.target.closest('.more'))p.classList.remove('on')});
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#upop').classList.remove('on')});
addEventListener('scroll',e=>{if(!$('#upop').contains(e.target))$('#upop').classList.remove('on')},true);
async function copy(t,m){try{await navigator.clipboard.writeText(t);toast(m)}catch(_){prompt('Скопируйте:',t)}}
$('#tb').addEventListener('click',async e=>{const cp=e.target.closest('[data-copy]');if(cp){const i=cp.dataset.copy,a=addr(i);copy(a,'Скопировано: '+(a==i?i:i+'@'+SRV.rds+'?key=…'));return}
 const b=e.target.closest('button');if(!b)return;const id=b.dataset.id;
 if(b.dataset.c=='go'){let pw='';if(b.dataset.pw=='1'){try{pw=(await api('/admin/api/devices/'+encodeURIComponent(id)+'/password')).password}catch(_){}}
  const dev=all.find(x=>x.id==id)||{};const qp=pw?'password='+encodeURIComponent(pw):'';
  const uSp='rustdesk://connection/new/'+encodeURIComponent(id)+(SRV.rds?'@'+SRV.rds:'')+'?'+(SRV.key?'key='+encodeURIComponent(SRV.key)+(qp?'&':''):'')+qp;
  const uPl='rustdesk://connection/new/'+encodeURIComponent(id)+(qp?'?'+qp:'');
  $('#mGo').href=fmt.checked?uSp:uPl;
  $('#mId').textContent=id;$('#mHost').textContent=(dev.hostname||'')+(dev.username?' · '+dev.username:'')+(dev.online?' · в сети':' · не в сети');
  $('#mb').classList.add('on')}
 if(b.dataset.c=='id')copy(id,'ID скопирован');
 if(b.dataset.c=='fav'){const on=b.dataset.on!='1';await api('/admin/api/devices/'+encodeURIComponent(id)+'/fav',{method:'POST',headers:H,body:JSON.stringify({fav:on})});toast(on?'Добавлено в избранное':'Убрано из избранного');load();return}
 if(b.dataset.c=='users'){const x=all.find(y=>y.id==id);if(x)openUpop(b,x);return}
 if(b.dataset.c=='dgrp'){const x=all.find(y=>y.id==id);if(x)openGpop(b,x,'d');return}
 if(b.dataset.c=='fld'){const x=all.find(y=>y.id==id);if(x)fldPop(b,[x.id],b.dataset.k,x[b.dataset.k]||'');return}
 if(b.dataset.c=='person'){const x=all.find(y=>y.id==id);if(!x)return;const v=prompt('Имя и фамилия пользователя '+(x.hostname||x.id)+' ('+(pcUsers(x).main||'—')+'). Пусто — убрать:',x.person||'');if(v===null)return;
  const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/person',{method:'POST',headers:H,body:JSON.stringify({person:v})});toast(r.ok?'Сохранено':'Ошибка '+r.status);load();return}
 if(b.dataset.c=='hw'){openHw(id);return}
 if(b.dataset.c=='sw'){openSw(id);return}
 if(b.dataset.c=='pwr'){const x=all.find(y=>y.id==id);if(x)askPower(x,b.dataset.a);return}
 if(b.dataset.c=='upd'){const x=all.find(y=>y.id==id);if(x)askUpd(x);return}
 if(b.dataset.c=='updc'){await api('/admin/api/devices/'+encodeURIComponent(id)+'/update/cancel',{method:'POST',headers:H});toast('Задание отменено');load();return}
 if(b.dataset.c=='wake'){b.disabled=true;try{const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/wake',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));
  toast(r.ok?'Пакет пробуждения отправлен — ПК включится через 10–60 с':(d.detail||('Ошибка '+r.status)))}finally{setTimeout(()=>b.disabled=false,3000)}return}
 if(b.dataset.c=='pw'){const d=await api('/admin/api/devices/'+encodeURIComponent(id)+'/password');copy(d.password,'Пароль скопирован')}
 if(b.dataset.c=='del'&&confirm('Удалить '+id+' из панели? Сам RustDesk на компьютере останется, пароль из панели пропадёт.')){await api('/admin/api/devices/'+encodeURIComponent(id),{method:'DELETE',headers:H});load()}});
$('#tb').addEventListener('change',async e=>{
 if(e.target.classList.contains('grp')){await api('/admin/api/devices/'+encodeURIComponent(e.target.dataset.id)+'/group',{method:'POST',headers:H,body:JSON.stringify({group:e.target.value})});toast('Группа сохранена');groups();return}
 if(!e.target.classList.contains('note'))return;
 await api('/admin/api/devices/'+encodeURIComponent(e.target.dataset.id)+'/note',{method:'POST',headers:H,body:JSON.stringify({note:e.target.value})});toast('Сохранено')});
$('#q').oninput=draw;
function bulkUi(){[...SEL].forEach(i=>{if(!all.some(x=>x.id==i))SEL.delete(i)});const n=SEL.size;$('#bulk').classList.toggle('on',n>0);
 $('#bulkN').textContent='Выбрано: '+n;$('#bulkLoc').hidden=$('#bulkPh').hidden=!CAN('edit');$('#bulkUpd').hidden=!CAN('update');const vis=SHOWN.filter(i=>SEL.has(i)).length,sa=$('#selAll');if(sa){sa.checked=SHOWN.length>0&&vis==SHOWN.length;sa.indeterminate=vis>0&&vis<SHOWN.length}}
$('#tb').addEventListener('change',e=>{if(e.target.classList.contains('sel')){e.target.checked?SEL.add(e.target.value):SEL.delete(e.target.value);e.target.closest('tr').classList.toggle('selr',e.target.checked);bulkUi()}});
$('#bulkClr').onclick=()=>{SEL.clear();draw()};
$('#bulkDel').onclick=async()=>{const ids=[...SEL];if(!ids.length)return;const names=ids.map(i=>{const x=all.find(y=>y.id==i)||{};return '• '+(x.hostname||'—')+' ('+i+')'}).slice(0,15).join('\n')+(ids.length>15?'\n… и ещё '+(ids.length-15):'');
 if(!confirm('Удалить '+ids.length+' '+(ids.length==1?'устройство':'устройств(а)')+' из панели?\n\n'+names+'\n\nRustDesk на самих компьютерах останется. Пароли из панели будут стёрты. Если компьютер снова выйдет в сеть, он появится как новый, но без пароля.'))return;
 const r=await api('/admin/api/devices/delete',{method:'POST',headers:H,body:JSON.stringify({ids})});SEL.clear();toast('Удалено: '+Math.max(r.panel,r.hbbs));load()};
$('#mx').onclick=()=>$('#mb').classList.remove('on');$('#mb').onclick=e=>{if((e.target.id=='mb'&&DOWN==e.target))$('#mb').classList.remove('on')};
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#mb').classList.remove('on')});
$('#mGo').addEventListener('click',()=>setTimeout(()=>$('#mb').classList.remove('on'),1500));
$('#out').onclick=async()=>{await fetch('/logout',{method:'POST',headers:H});location.reload()};
$('#rb').onclick=async()=>{await api('/admin/api/rebuild',{method:'POST',headers:H});toast('Запущено');setTimeout(st,1500)};
async function st(){const s=await api('/admin/api/status');$('#cl').href=s.client_url;SRV={rds:s.rds_host,key:s.key};
 const t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 $('#bs').innerHTML=`RustDesk <b>${esc(s.version||'—')}</b> · проверено ${t(s.checked_at)} · собрано ${t(s.built_at)}${s.busy?' · <b>идёт сборка…</b>':''}${s.error?'<div style="color:var(--err)">'+esc(s.error)+'</div>':''}
 <div class="mut" style="margin-top:6px">Сервер для клиентов: ${esc(s.rds_host)} · API: ${esc(s.api)}</div><div class="mut">Файлы: ${s.files.map(esc).join(', ')||'—'}</div>`;
 $('#bl').textContent=(s.log||[]).slice(-12).join('\n');if(s.busy)setTimeout(st,3000)}
let USERS=[];
let GPU=null;
let GPK='u';function openGpop(btn,u,kind){GPU=u;GPK=kind||'u';const p=$('#gpop'),r=btn.getBoundingClientRect();$('#gpopT').textContent='Группы «'+(GPK=='d'?(u.hostname||u.id):u.username)+'»';drawGpop();$('#gpopN').value='';
 p.classList.add('on');const w=p.offsetWidth,h=p.offsetHeight;let x=Math.min(r.left,innerWidth-w-8),y=r.bottom+4;if(y+h>innerHeight-8)y=Math.max(8,r.top-h-4);
 p.style.left=Math.max(8,x)+'px';p.style.top=y+'px'}
function drawGpop(){const mine=new Set(GPU.groups||[]),all=[...new Set([...GROUPS,...mine])].sort((a,b)=>a.localeCompare(b,'ru'));
 $('#gpopL').innerHTML=all.map(g=>`<label><input type="checkbox" value="${esc(g)}" ${mine.has(g)?'checked':''}>${esc(g)}</label>`).join('')||'<div class="mut" style="padding:6px 12px">Групп пока нет — введите название ниже</div>'}
async function saveGpop(list){const u=GPU,dev=GPK=='d';
 const r=await fetch(dev?'/admin/api/devices/'+encodeURIComponent(u.id)+'/group':'/admin/api/users/'+encodeURIComponent(u.username)+'/groups',{method:'POST',headers:H,body:JSON.stringify({groups:list})});
 if(!r.ok){toast('Ошибка '+r.status);return}const d=await r.json();u.groups=d.groups;u.group=d.groups.join(', ');
 const cell=document.querySelector(dev?`.gpick[data-c="dgrp"][data-id="${CSS.escape(u.id)}"]`:`.gpick[data-u="${CSS.escape(u.username)}"]`);if(cell)cell.innerHTML=(u.groups.map(g=>`<span class="chip">${esc(g)}</span>`).join('')||'<span class="mut">—</span>')+'<span class="ar">▾</span>';
 if(d.groups.some(g=>!GROUPS.includes(g)))groups();drawGpop();toast('Группы сохранены')}
$('#gpopL').addEventListener('change',()=>saveGpop([...document.querySelectorAll('#gpopL input:checked')].map(i=>i.value)));
$('#gpopN').addEventListener('keydown',e=>{if(e.key!='Enter')return;e.preventDefault();const v=e.target.value.trim();if(!v)return;e.target.value='';
 saveGpop([...new Set([...(GPU.groups||[]),v])])});
document.addEventListener('mousedown',e=>{const p=$('#gpop');if(p.classList.contains('on')&&!p.contains(e.target)&&!e.target.closest('.gpick'))p.classList.remove('on')});
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#gpop').classList.remove('on')});
addEventListener('scroll',e=>{if(!$('#gpop').contains(e.target))$('#gpop').classList.remove('on')},true);
let GROUPS=[];
async function groups(){const g=await api('/admin/api/groups');GROUPS=g.groups;$('#grpList').innerHTML=g.groups.map(x=>`<option value="${esc(x)}">`).join('')}
async function tokens(){const d=await api('/admin/api/tokens');const t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 const dev=id=>{const x=all.find(y=>y.id==id);return x?esc(x.hostname||id)+' <span class="mut">'+esc(id)+'</span>':esc(id)};
 $('#tkb').innerHTML=d.tokens.map(k=>`<tr><td class="id">${esc(k.username)}</td><td>${(k.client_id||'').startsWith('installer')?'🧩 '+esc(k.client_id):(k.client_id?dev(k.client_id):'<span class="mut">—</span>')}</td>
 <td>${t(k.created_at)}</td><td>${t(k.last_used)}</td><td><button class="d" data-tk="${esc(k.ref)}">Отозвать</button></td></tr>`).join('')||'<tr><td colspan="5" class="mut">Нет активных входов</td></tr>'}
$('#tkb').addEventListener('click',async e=>{const b=e.target.closest('button[data-tk]');if(!b)return;
 if(!confirm('Отозвать ключ? Этот RustDesk выйдет из аккаунта.'))return;await api('/admin/api/tokens/'+b.dataset.tk,{method:'DELETE',headers:H});tokens();toast('Отозвано')});
$('#dlMe').addEventListener('click',()=>toast('Собираю установщик… Он подключит RustDesk к вашему аккаунту — не передавайте его другим'));
async function users(){const d=await api('/admin/api/users');USERS=d.users;lockLoad();const t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 await rolesLoad();
 $('#ub').innerHTML=USERS.map(u=>`<tr><td class="ck"><input type="checkbox" class="usel" value="${esc(u.username)}"></td><td class="id">${ava(u.username,u.avatar,u.display_name)} ${esc(u.username)}${u.master?' <span class="chip" title="Мастер-администратор: все права; администраторов назначает, меняет и снимает только он">мастер</span>':''}</td><td>${esc(u.display_name)}</td><td>${u.is_admin?'<span class="chip">администратор</span>':'<span class="chip">пользователь</span>'}${u.source=='ad'?'<span class="chip" title="Учётка из Active Directory: пароль и группы берутся из AD при каждом входе">AD</span>':''}${u.pin?(u.pin_locked?'<span class="chip w" title="5 неверных ПИН — вход через домен заблокирован до сброса">ПИН заблокирован</span>':'<span class="chip" title="Входит через домен (Kerberos) с ПИН">ПИН</span>'):''}</td>
 <td><button class="gpick" data-c="grp" data-u="${esc(u.username)}" title="Выбрать группы">${(u.groups||[]).map(g=>`<span class="chip">${esc(g)}</span>`).join('')||'<span class="mut">—</span>'}<span class="ar">▾</span></button></td><td>${roleSel('urole',u.username,u.role,true)}${(u.ad_roles||[]).map(r=>`<span class="chip" title="Из сопоставления групп AD">AD: ${esc(roleTitle(r))}</span>`).join('')}${u.is_admin?'':`<button class="uprm" data-c="uperm" data-u="${esc(u.username)}" title="Личные права пользователя — добавляются к правам шаблонов">Права${(u.perms||[]).length?' <span class="chip">+'+u.perms.length+' личн.</span>':''} ▾</button>`}</td><td>${u.is_admin?'<span class="mut">все</span>':u.devices}</td><td>${t(u.last_login)}</td>
 <td><div class="acts">${u.is_admin?'':`<button class="p" data-c="devs" data-u="${esc(u.username)}">Компьютеры</button>`}<button data-c="edit" data-u="${esc(u.username)}">Изменить</button>${u.source=="ad"?"":`<button data-c="pwr" data-u="${esc(u.username)}" title="Задать новый случайный пароль и показать его">🔑 Сбросить пароль</button>`}${u.totp?`<button data-c="tfar" data-u="${esc(u.username)}" title="2FA включена. Сбросить, если потерян телефон">🔐 сброс 2FA</button>`:''}${u.pin?`<button data-c="pinr" data-u="${esc(u.username)}" title="Забыт или заблокирован ПИН: при следующем входе через домен пользователь придумает новый; запомненные браузеры отвязываются">🔢 сброс ПИН</button>`:''}${u.username!=ME.username?`<button class="d" data-c="udel" data-u="${esc(u.username)}">✕</button>`:''}</div></td></tr>`).join('')}
// 1.0.13: личные права — строка под пользователем: галочки по всем правам; права из шаблонов/групп/AD показаны справа
function upermRow(tr,u){const own=new Set(u.perms||[]),src=u.perm_src||{};const r=document.createElement('tr');r.className='upermrow';
 r.innerHTML=`<td colspan="9"><div class="uperm"><div class="mut" style="margin-bottom:6px">Личные права <b>${esc(u.username)}</b> — добавляются к правам шаблонов. Действуют только на компьютеры его групп. Уже есть из шаблонов — подписано справа.</div>
 <div class="upg">${Object.keys(PKEYS).map(k=>`<label class="upi"><input type="checkbox" value="${esc(k)}"${own.has(k)?' checked':''}><span>${esc(PKEYS[k])}${src[k]?`<small class="mut" title="${esc(src[k].join('; '))}">уже есть: ${esc(src[k].join('; '))}</small>`:''}</span></label>`).join('')}</div>
 <div style="margin-top:8px"><label class="mut">Действуют до <input type="date" class="upu" value="${u.perms_until?new Date(u.perms_until*1000).toISOString().slice(0,10):''}" title="Пусто — бессрочно"></label>${u.perms_until&&u.perms_until*1000<Date.now()?' <b>срок истёк — личные права не действуют</b>':''}</div>
 <div class="acts" style="margin-top:8px"><button class="p" data-c="upsave" data-u="${esc(u.username)}">Сохранить</button><button data-c="upclose" data-u="${esc(u.username)}">Закрыть</button></div></div></td>`;tr.after(r)}
$('#ub').addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;const u=USERS.find(x=>x.username==b.dataset.u);if(!u)return;
 if(b.dataset.c=='uperm'){const tr=b.closest('tr'),nx=tr.nextElementSibling;if(nx&&nx.classList.contains('upermrow')){nx.remove();return}await rolesLoad();upermRow(tr,u);return}
 if(b.dataset.c=='upclose'){b.closest('tr').remove();return}
 if(b.dataset.c=='upsave'){const ps=[...b.closest('tr').querySelectorAll('.upi input:checked')].map(x=>x.value);
  const r=await fetch('/admin/api/users/'+encodeURIComponent(u.username)+'/perms',{method:'POST',headers:H,body:JSON.stringify({perms:ps,until:b.closest('tr').querySelector('.upu').value||'0'})});const d=await r.json().catch(()=>({}));
  if(!r.ok){toast(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||'Ошибка '+r.status);return}toast('Личные права сохранены');users();return}
 if(b.dataset.c=='devs')openDevs(u);
 if(b.dataset.c=='tfar'){if(!confirm('Выключить двухфакторную защиту у '+u.username+' и завершить его сессии? Делайте это, только если он потерял телефон.'))return;
  const r=await fetch('/admin/api/users/'+encodeURIComponent(u.username)+'/2fa-reset',{method:'POST',headers:H});toast(r.ok?'2FA сброшена':'Ошибка '+r.status);users();return}
 if(b.dataset.c=='pinr'){if(!confirm('Сбросить ПИН у '+u.username+'? При следующем входе через домен он придумает новый, запомненные браузеры отвяжутся.'))return;
  const r=await fetch('/admin/api/users/'+encodeURIComponent(u.username)+'/pin/reset',{method:'POST',headers:H});toast(r.ok?'ПИН сброшен':'Ошибка '+r.status);users();return}
 if(b.dataset.c=='pwr'){if(!confirm('Сбросить пароль пользователю '+u.username+'? Будет задан новый случайный пароль, его сессии в панели и входы в RustDesk завершатся.'))return;
  const r=await fetch('/admin/api/users/'+encodeURIComponent(u.username)+'/pw-reset',{method:'POST',headers:H});let d={};try{d=await r.json()}catch(_){}
  if(!r.ok){toast(d.detail||('Ошибка '+r.status));return}pwShow('Новый пароль: '+u.username,'Старый пароль больше не действует.',d.password);users();return}
 if(b.dataset.c=='grp'){openGpop(b,u);return}
 if(b.dataset.c=='edit'){$('#uName').value=u.username;$('#uDisp').value=u.display_name||'';$('#uGrp').value=(u.groups||[]).join(', ');$('#uAdm').checked=u.is_admin;$('#uPw').value='';$('#uPw').placeholder='пусто — без изменений; 🎲 — новый';$('#uName').focus()}
 if(b.dataset.c=='udel'&&confirm('Удалить пользователя '+u.username+'? Он выйдет из RustDesk на всех компьютерах.')){await api('/admin/api/users/'+encodeURIComponent(u.username),{method:'DELETE',headers:H});users();toast('Удалено')}});
async function savePerm(el,kind){const box=el.closest('.perm'),key=kind=='u'?'data-pu':'data-pg',name=el.getAttribute(key);
 const v=f=>box.querySelector(`[data-f=${f}]`).checked;
 const r=await fetch('/admin/api/'+(kind=='u'?'users':'groups')+'/'+encodeURIComponent(name)+'/perms',{method:'POST',headers:H,body:JSON.stringify({can_connect:v('can_connect'),can_password:v('can_password')})});
 toast(r.ok?'Права сохранены':'Ошибка '+r.status);if(!r.ok)el.checked=!el.checked}
$('#ub').addEventListener('change',e=>{if(e.target.matches('[data-pu]'))savePerm(e.target,'u')});
$('#gb').addEventListener('change',e=>{if(e.target.matches('[data-pg]'))savePerm(e.target,'g')});
$('#uf').onsubmit=async e=>{e.preventDefault();
 const r=await fetch('/admin/api/users',{method:'POST',headers:H,body:JSON.stringify({username:$('#uName').value.trim(),display_name:$('#uDisp').value,password:$('#uPw').value,groups:$('#uGrp').value.split(',').map(x=>x.trim()).filter(Boolean),is_admin:$('#uAdm').checked})});
 if(!r.ok){let d={};try{d=await r.json()}catch(_){}toast(d.detail||('Ошибка '+r.status));return}
 const nm=$('#uName').value.trim(),pw=$('#uPw').value;$('#uf').reset();$('#uPw').placeholder='мин. 8 символов';toast('Сохранено');users();groups();
 if(pw)pwShow('Пароль: '+nm,'Сохранено. Проверьте раскладку и регистр при входе.',pw);uPwGen()};
// ---- блокировки входа: после 8 неверных попыток адрес ждёт 15 минут; администратор может снять
async function lockLoad(){let d;try{d=await api('/admin/api/lockouts')}catch(_){return}const b=$('#lockBox'),L=d.items||[];b.hidden=!L.length;if(!L.length){b.innerHTML='';return}
 const m=s=>Math.max(1,Math.ceil(s/60))+' мин';
 b.innerHTML='<div class="lr"><span>🔒 <b style="font-family:inherit">Блокировки входа</b> <span class="mut">— после '+L[0].limit+' неверных попыток вход с адреса закрыт на 15 минут</span></span><button type="button" class="p" data-lk="">Сбросить все</button></div>'
  +L.map(x=>`<div class="lr"><b>${esc(x.ip)}</b>${x.user?`<span>логин: <b>${esc(x.user)}</b></span>`:''}<span class="mut">${x.kind} · попыток ${x.count}/${x.limit} · ${x.blocked?'<span style="color:var(--err)">заблокирован</span>, ещё '+m(x.ttl):'сброс через '+m(x.ttl)}</span><button type="button" data-lk="${esc(x.key)}">Сбросить</button></div>`).join('')}
$('#lockBox').addEventListener('click',async e=>{const b=e.target.closest('button[data-lk]');if(!b)return;
 const r=await fetch('/admin/api/lockouts/clear',{method:'POST',headers:H,body:JSON.stringify({key:b.dataset.lk})});toast(r.ok?'Блокировка снята':'Ошибка '+r.status);lockLoad()});
async function uPwGen(){try{const d=await api('/admin/api/gen-password');$('#uPw').value=d.password}catch(_){}}
function pwCopy(v){const ok=()=>toast('Скопировано');if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(v).then(ok,()=>{});else{const t=document.createElement('textarea');t.value=v;document.body.appendChild(t);t.select();try{document.execCommand('copy');ok()}catch(_){}t.remove()}}
function pwShow(title,hint,pw){$('#pwshowT').textContent=title;$('#pwshowH').textContent=hint||'';$('#pwshowV').value=pw;$('#pwshow').classList.add('on');setTimeout(()=>$('#pwshowV').select(),50)}
$('#uPwGen').onclick=uPwGen;$('#uPwCp').onclick=()=>{const v=$('#uPw').value;if(v)pwCopy(v)};
$('#pwshowCp').onclick=()=>pwCopy($('#pwshowV').value);$('#pwshowx').onclick=()=>{$('#pwshow').classList.remove('on');$('#pwshowV').value=''};
const TABS={sets:'tabSets',rep:'tabRep',soft:'tabSoft',sDict:'tabSDict',dev:'tabDev',usr:'tabUsr',grp:'tabGrp',role:'tabRole',sw:'tabSw',ad:'tabAd',sView:'tabSView',sConn:'tabSConn',sAgent:'tabSAgent',sBk:'tabSBk',sPwr:'tabSPwr',sInst:'tabSInst',sPlug:'tabSPlug',sTime:'tabSTime'};
function sideOpen(on){$('#side').classList.toggle('on',on);$('#scrim').classList.toggle('on',on);$('#menuBtn').setAttribute('aria-expanded',on)}
function sideClose(){sideOpen(false)}
document.querySelectorAll('.tabs.main button').forEach(b=>b.onclick=()=>{const t=b.dataset.tab;if(typeof paneOff=='function')paneOff();if(typeof gmHide=='function')gmHide();navPush({tab:t});document.querySelectorAll('.tabs.main button').forEach(x=>x.classList.toggle('on',x==b));
 for(const k in TABS){const el=$('#'+TABS[k]);if(el)el.hidden=k!=t}
 const tt=(b.querySelector('span')||b).textContent;$('#ttl').textContent=tt;document.title=(NEW&&NEW.size&&t=='dev'?'('+NEW.size+') ':'')+'RDS · '+tt.toLowerCase();
 $('#q').style.display=t=='dev'?'':'none';$('#hdrOs').hidden=t!='sw';sideClose();try{localStorage.setItem('rds_tab',t)}catch(e){}
 if(t=='role')roleTab();if(t=='sPlug')plTab();if(t=='sTime')tmoTab();if(t=='rep')repTab();if(t=='soft')softTab();if(t=='sDict')dictTab();if(t=='sw'){swTab();if(!window.SWST0){window.SWST0=1;let v='';try{v=localStorage.getItem('rds_swst')||''}catch(e){}const sb=v&&v!='inv'&&$('#swTabs [data-st='+v+']');if(sb)sb.click()}}if(t=='ad')adLoad();if(t=='grp')grpTab();if(t=='usr'){users();tokens()}if(t=='sBk'&&ADM)bkLoad()});
const MQS=matchMedia('(max-width:760px)');
function miniSet(on){$('#app').classList.toggle('mini',on);$('#menuBtn').title=on?'Развернуть меню':'Свернуть меню';try{localStorage.setItem('rds_mini',on?'1':'')}catch(e){}}
try{if(localStorage.getItem('rds_mini'))miniSet(true)}catch(e){}
document.querySelectorAll('#nav button,.nav2 button').forEach(b=>{const t=b.querySelector('span');if(!b.title)b.title=(t?t.textContent:b.textContent.replace((b.querySelector('i')||{}).textContent||'','')).replace(/[…]/g,'').trim()});
