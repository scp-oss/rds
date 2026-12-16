// RDS-панель, админка: вкладка «Отчёты».
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---- 1.0.7: отчёты по железу — выбор столбцов, «Список» / «Партии», CSV
let REP={fields:[],rows:[]},RSEL=null,RMODE='list';
try{RSEL=JSON.parse(localStorage.getItem('rds_repcols')||'null');RMODE=localStorage.getItem('rds_repmode')||'list'}catch(_){}
async function repTab(){try{REP=await api('/admin/api/reports')}catch(_){toast('Нет доступа к отчётам');return}
 if(!Array.isArray(RSEL))RSEL=['hostname',...REP.fields.filter(f=>f.hw).map(f=>f.k)];RSEL=RSEL.filter(k=>REP.fields.some(f=>f.k==k));
 const opt=(id,vals,first)=>{const el=$(id),cur=el.value;el.innerHTML=first+vals.map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join('');el.value=vals.includes(cur)?cur:''};
 opt('#rGrp',[...new Set(REP.rows.flatMap(r=>r.groups?r.groups.split(', '):[]))].sort((a,b)=>a.localeCompare(b,'ru')),'<option value="">Все группы</option>');
 opt('#rLoc',[...new Set(REP.rows.map(r=>r.location).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'ru')),'<option value="">Любая локация</option>');
 const grp=(t,hw)=>`<div class="popH">${t}</div>`+REP.fields.filter(f=>f.hw==hw).map(f=>`<label class="popF"><input type="checkbox" data-rk="${f.k}"${RSEL.includes(f.k)?' checked':''}>${esc(f.t)}</label>`).join('');
 $('#rColL').innerHTML=grp('Комплектующие',true)+grp('Сведения о ПК',false);
 document.querySelectorAll('#rMode button').forEach(b=>b.classList.toggle('on',b.dataset.m==RMODE));repHead()}
function repSave(){try{localStorage.setItem('rds_repcols',JSON.stringify(RSEL));localStorage.setItem('rds_repmode',RMODE)}catch(_){}}
let RFLT={};   // фильтры столбцов отчёта: ключ → текст («содержит», без регистра)
function repCols(){return REP.fields.filter(f=>RSEL.includes(f.k))}
function repRows(){const g=$('#rGrp').value,o=$('#rOs').value,l=$('#rLoc').value,N=v=>String(v||'').toLowerCase().replace(/ё/g,'е'),F=Object.entries(RFLT).filter(([k,v])=>v&&RSEL.includes(k));
 return REP.rows.filter(r=>(!g||(r.groups||'').split(', ').includes(g))&&(!o||devPlat(r.os)==o)&&(!l||r.location==l)&&F.every(([k,v])=>N(r[k]).includes(N(v))))}
function repData(){const cols=repCols(),L=repRows();
 if(RMODE=='list')return {head:cols.map(c=>c.t),rows:L.map(r=>cols.map(c=>r[c.k]||'')),n:L.length,pcs:L.length};
 const m=new Map();for(const r of L){const key=JSON.stringify(cols.map(c=>r[c.k]||''));if(!m.has(key))m.set(key,[]);m.get(key).push(r.hostname||r.id)}
 const rows=[...m.entries()].map(([k,h])=>[h.length,...JSON.parse(k),h.sort((a,b)=>a.localeCompare(b,'ru')).join(', ')]).sort((a,b)=>b[0]-a[0]);
 return {head:['Кол-во',...cols.map(c=>c.t),'Компьютеры'],rows,n:rows.length,pcs:L.length}}
// заголовок с полями фильтра — перерисовывается только при смене столбцов/режима (иначе поле теряет фокус при вводе)
function repHead(){const cols=repCols(),batch=RMODE=='batch',dl=k=>[...new Set(REP.rows.map(r=>r[k]).filter(Boolean))].sort((a,b)=>String(a).localeCompare(String(b),'ru')).slice(0,300);
 const th=cols.map(c=>`<th>${esc(c.t)}</th>`).join(''),tf=cols.map(c=>`<th class="rf"><input data-rf="${c.k}" list="rdl_${c.k}" placeholder="содержит…" value="${esc(RFLT[c.k]||'')}"><datalist id="rdl_${c.k}">${dl(c.k).map(v=>`<option value="${esc(v)}">`).join('')}</datalist></th>`).join('');
 $('#rHead').innerHTML=batch?`<th>Кол-во</th>${th}<th>Компьютеры</th>`:th;
 $('#rFlt').innerHTML=cols.length?(batch?`<th></th>${tf}<th></th>`:tf):'';repDraw()}
function repDraw(){const d=repData(),batch=RMODE=='batch',nf=Object.entries(RFLT).filter(([k,v])=>v&&RSEL.includes(k)).length;
 $('#rHint').textContent=(batch?'Партии: ПК с одинаковыми значениями всех отмеченных столбцов собраны в одну строку. Для партий отмечайте только комплектующие — имя ПК, IP и MAC у всех разные.':'Каждый ПК отдельной строкой. Столбцы выбираются кнопкой «Столбцы ▾»; выбор запоминается.')+' Под заголовками — фильтры по значениям (например, процессор «i5-10400»); CSV выгружает то, что осталось после фильтров.';
 $('#rCnt').textContent=(batch?`партий: ${d.n} · ПК: ${d.pcs}`:`ПК: ${d.n}`)+(nf?` · фильтров: ${nf}`:'');$('#rFClr').hidden=!nf;
 $('#rBody').innerHTML=d.rows.length?d.rows.map(r=>'<tr>'+r.map((v,i)=>batch&&i==0?`<td class="rcnt">${v}</td>`:batch&&i==r.length-1?`<td class="rpcs">${esc(v)}</td>`:`<td>${esc(v)||'<span class="mut">—</span>'}</td>`).join('')+'</tr>').join(''):`<tr><td colspan="${d.head.length||1}" class="mut">Нет ПК под выбранные фильтры</td></tr>`}
$('#rFlt').addEventListener('input',e=>{const k=e.target.dataset.rf;if(!k)return;RFLT[k]=e.target.value.trim();repDraw()});
$('#rFClr').onclick=()=>{RFLT={};repHead()};
$('#rColL').addEventListener('change',e=>{const k=e.target.dataset.rk;if(!k)return;RSEL=e.target.checked?[...RSEL,k]:RSEL.filter(x=>x!=k);RSEL=REP.fields.map(f=>f.k).filter(x=>RSEL.includes(x));repSave();repHead()});
const rSet=ks=>{RSEL=ks;repSave();document.querySelectorAll('#rColL input').forEach(i=>i.checked=RSEL.includes(i.dataset.rk));repHead()};
// 1.0.14: выбор столбцов — выпадающий список с чекбоксами (как «Столбцы ▾» в «Устройствах»)
function rColClose(){const p=$('#rColPop');if(p.hidden)return;p.hidden=true;document.removeEventListener('mousedown',rColOut,true)}
function rColOut(ev){const p=$('#rColPop');if(!p.contains(ev.target)&&!ev.target.closest('#rColBtn'))rColClose()}
$('#rColBtn').onclick=e=>{const p=$('#rColPop');if(!p.hidden){rColClose();return}
 p.hidden=false;const r=e.currentTarget.getBoundingClientRect();p.style.position='fixed';
 p.style.left=Math.max(8,Math.min(r.left,innerWidth-Math.min(300,innerWidth-16)-8))+'px';p.style.top=(r.bottom+4)+'px';p.style.maxHeight=Math.max(160,innerHeight-r.bottom-16)+'px';
 setTimeout(()=>document.addEventListener('mousedown',rColOut,true),0)};
$('#rColOk').onclick=rColClose;
document.addEventListener('keydown',e=>{if(e.key=='Escape')rColClose()});
$('#rAll').onclick=()=>rSet(REP.fields.map(f=>f.k));$('#rHw').onclick=()=>rSet(REP.fields.filter(f=>f.hw).map(f=>f.k));$('#rNone').onclick=()=>rSet([]);
['rGrp','rOs','rLoc'].forEach(id=>$('#'+id).addEventListener('change',repDraw));
$('#rMode').addEventListener('click',e=>{const b=e.target.closest('button[data-m]');if(!b)return;RMODE=b.dataset.m;repSave();document.querySelectorAll('#rMode button').forEach(x=>x.classList.toggle('on',x==b));repHead()});
$('#rCsv').onclick=()=>{const d=repData();if(!d.head.length){toast('Отметьте хотя бы один столбец');return}const q=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
 const b=new Blob(['﻿'+[d.head,...d.rows].map(r=>r.map(q).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'}),a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download='rds-otchet-'+(RMODE=='batch'?'partii-':'')+new Date().toISOString().slice(0,10)+'.csv';document.body.appendChild(a);a.click();a.remove();toast('Выгружено строк: '+d.rows.length)};
async function meLoad(){ME=await api('/admin/api/me');ADM=!!ME.is_admin;$('#repNav').style.display=CAN('reports')?'':'none';$('#softNav').style.display=CAN('soft')||CAN('soft_up')?'':'none';$('#dictNav').style.display=CAN('edit')?'':'none';if(!ADM||!SRV.rds)SRV=ME.srv||SRV;
 $('#fmtSw').style.display=ME.perms&&ME.perms.connect?'':'none';document.querySelector('.tabs.main [data-tab=sConn]').style.display=ADM||(ME.perms&&ME.perms.connect)?'':'none';$('#meName').innerHTML=ava(ME.username,ME.avatar,ME.display_name)+' '+esc(ME.display_name||ME.username)+(ADM?' · администратор':'');$('#meName').title='Аватарка';$('#dc').checked=!!(ME.perms&&ME.perms.direct);if(!window.TAB0){window.TAB0=1;let t='';try{t=localStorage.getItem('rds_tab')||''}catch(e){}const b=t&&t!='dev'&&document.querySelector('.tabs.main [data-tab='+t+']');if(b&&getComputedStyle(b).display!='none')b.click()}}
async function pwLoad(){try{const s=await api('/admin/api/settings');if($('#invLen')){$('#invLen').value=String(s.invite_len||6);$('#invLen').dataset.v=String(s.invite_len||6)}if($('#gLinks'))$('#gLinks').checked=!!s.group_links;if($('#qOn'))$('#qOn').checked=!!s.quarantine;$('#jTmo').value=s.job_timeout_min||30;if($('#tSess')){$('#tSess').value=s.session_ttl_h;$('#tElev').value=s.elev_ttl_min;$('#tPin').value=s.pin_dev_days}$('#pwSd').value=s.pwr_shutdown_delay;$('#pwRd').value=s.pwr_reboot_delay;$('#pwMsg').value=s.pwr_message;$('#pwDef').dataset.m=s.pwr_default_message||'';$('#akStrict').checked=!!s.agent_key_strict;$('#a2fa').checked=!!s.admin_2fa_required;$('#isp').checked=!!s.isp_lookup;$('#ispSw').title=$('#ispSw').title.split('\n')[0]+(s.isp_lookup?'\n'+(s.isp_err?'Ошибка: '+s.isp_err:(s.isp_db?'База: '+s.isp_db:'База загружается…')):'');$('#akInfo').textContent=s.agents_unbound?'Не привязано ПК: '+s.agents_unbound:'Все ПК привязаны'}catch(_){}}
$('#qOn').onchange=async e=>{const on=e.target.checked;if(on&&!confirm('Включить карантин? Новые ПК будут ждать, пока администратор их примет; пользователи групп увидят ПК только после этого.')){e.target.checked=false;return}
 try{await api('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({quarantine:on})})}catch(_){e.target.checked=!on;toast('Ошибка');return}toast(on?'Карантин включён':'Карантин выключен')};
$('#akStrict').onchange=async e=>{const on=e.target.checked;if(on&&!confirm('Включить строгий режим? ПК без своего ключа перестанут получать команды и задания, пока администратор не разрешит им привязку.')){e.target.checked=false;return}
 try{await api('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({agent_key_strict:on})})}catch(_){e.target.checked=!on;toast('Ошибка');return}pwLoad();toast(on?'Строгий режим включён':'Строгий режим выключен')};
if($('#jTmoSave'))$('#jTmoSave').onclick=async()=>{const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({job_timeout_min:Math.round(+$('#jTmo').value)})});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}$('#jTmo').value=d.job_timeout_min;toast('Тайм-аут установщика: '+d.job_timeout_min+' мин')};
$('#pwDef').onclick=()=>{$('#pwSd').value=60;$('#pwRd').value=60;$('#pwMsg').value=$('#pwDef').dataset.m||''};
$('#pwSave').onclick=async()=>{const b={pwr_shutdown_delay:Math.round(+$('#pwSd').value),pwr_reboot_delay:Math.round(+$('#pwRd').value),pwr_message:$('#pwMsg').value};
 const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify(b)});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(d.detail||'Ошибка '+r.status);return}
 ME.power={shutdown_delay:d.pwr_shutdown_delay,reboot_delay:d.pwr_reboot_delay};$('#pwMsg').value=d.pwr_message;draw();toast('Сохранено: выключение через '+hSec(d.pwr_shutdown_delay)+', перезагрузка через '+hSec(d.pwr_reboot_delay))};
$('#invLen').onchange=async e=>{const v=+e.target.value,was=e.target.dataset.v||'6';
 if(!confirm('Длина кода приглашения: '+v+' цифр. Все текущие приглашения будут отозваны, по ним больше не установиться. Продолжить?')){e.target.value=was;return}
 const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({invite_len:v})});const d=await r.json().catch(()=>({}));
 if(!r.ok){e.target.value=was;toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 e.target.dataset.v=String(d.invite_len);document.querySelectorAll('#gb tr.invrow').forEach(x=>x.remove());toast('Коды приглашений: '+d.invite_len+' цифр — старые отозваны')};
$('#gLinks').onchange=async e=>{const on=e.target.checked;
 if(on&&!confirm('Включить ссылки по названию группы? Любой, кто знает название группы, сможет установить в неё компьютер, и не будет видно, кто его пригласил.')){e.target.checked=false;return}
 const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({group_links:on})});const d=await r.json().catch(()=>({}));
 if(!r.ok){e.target.checked=!on;toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 document.querySelectorAll('#gb tr.invrow').forEach(x=>x.remove());toast(on?'Ссылки по названию группы включены':'Ссылки по названию группы выключены — только приглашения')};
$('#dc').onchange=async e=>{const on=e.target.checked;try{await api('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({direct_connect:on})})}catch(_){e.target.checked=!on;toast('Ошибка');return}
 await meLoad();drawHead();draw();toast(on?'Прямое подключение включено':'Пароли выключены для всех: подключение — только с согласия пользователя ПК')};
