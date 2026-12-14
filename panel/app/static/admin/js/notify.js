// RDS-панель, админка: уведомления (колокольчик).
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---- уведомления (колокольчик): новые ПК и пользователи AD, неудачные задания, аварии копий и хранилищ
let NOTI={notices:[],unread:0,crit:0};const NICO={crit:'⛔',warn:'⚠️',info:'🆕'};

async function notLoad(){try{NOTI=await api('/admin/api/notices')}catch(_){return}const n=$('#bellN');n.hidden=!NOTI.unread;n.textContent=NOTI.unread>99?'99+':NOTI.unread;
 $('#bell').classList.toggle('crit',NOTI.crit>0);$('#bell').title=NOTI.unread?'Уведомления: '+NOTI.unread+(NOTI.crit?' (аварий: '+NOTI.crit+')':''):'Уведомления';if(!$('#bellPop').hidden)notDraw()}
function notDraw(){$('#bellL').innerHTML=NOTI.notices.length?NOTI.notices.map((x,i)=>`<button type="button" class="ni ${x.level}${x.unread?' un':''}" data-i="${i}"><span class="ico">${NICO[x.level]}</span><span class="nt"><b>${esc(x.title)}</b><span class="mut">${esc(x.text||'')}</span><span class="mut nts">${x.level=='crit'?'сейчас':ago(x.ts)}</span></span></button>`).join(''):'<div class="mut" style="padding:14px">Уведомлений нет</div>'}
$('#bell').onclick=()=>{const p=$('#bellPop');p.hidden=!p.hidden;if(!p.hidden){notDraw();notLoad()}};
$('#bellSeen').onclick=async()=>{await fetch('/admin/api/notices/seen',{method:'POST',headers:H});await notLoad();notDraw()};
$('#bellClr').onclick=async()=>{const r=await fetch('/admin/api/notices/clear',{method:'POST',headers:H});await notLoad();notDraw();toast(r.ok?(NOTI.crit?'Очищено. Аварии остаются, пока не устранены':'Уведомления очищены'):'Ошибка '+r.status)};
$('#bellL').addEventListener('click',e=>{const b=e.target.closest('.ni');if(!b)return;const x=NOTI.notices[+b.dataset.i];$('#bellPop').hidden=true;const tb=t=>document.querySelector('.tabs.main [data-tab='+t+']');
 if(x.go=='dev'){tb('dev').click();$('#q').value=x.ref||'';draw()}
 else if(x.go=='jobs'){tb('sw').click();setTimeout(()=>document.querySelector('#swTabs [data-st=jobs]')?.click(),50)}
 else{const t=tb(x.go);if(t)t.click()}});
setInterval(()=>{if(!document.hidden)notLoad()},60000);
async function init(){await meLoad();notLoad();
 document.querySelectorAll('.adm').forEach(el=>{if(!ADM)el.style.display='none'});
 $('#clogBtn').hidden=!CAN('log');$('#minvBtn').hidden=!CAN('invite');$('#apitBtn').hidden=!CAN('api');$('#gpBtn').hidden=!(ADM||((ME.perms||{}).gadmin||[]).length);$('#csvBtn').hidden=!CAN('export');$('#bulkDel').hidden=!CAN('delete');
 await plugLoad();drawHead();await load();
 if(ADM){uPwGen();st();groups();adStatus();pwLoad();setInterval(()=>{if(!document.hidden)adStatus()},60000)}
 setInterval(()=>{const a=document.activeElement?.className;if(!document.hidden&&a!='note'&&a!='grp')load()},5000)}



