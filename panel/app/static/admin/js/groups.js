// RDS-панель, админка: вкладка «Группы»: заметки, приглашения, состав.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// заметка группы — прямо в таблице (поле как у устройств), сохраняется при выходе из поля / Enter
$('#gb').addEventListener('change',async e=>{const t=e.target;if(!t.classList.contains('gnote'))return;const n=t.dataset.n,g=GITEMS.find(x=>x.name==n);
 if(await gpost({name:n,note:t.value})){if(g)g.note=t.value;toast('Заметка сохранена')}});
$('#gb').addEventListener('keydown',e=>{if(e.key=='Enter'&&e.target.classList.contains('gnote'))e.target.blur()});
// 1.0.17: приглашения — список под группой (и в «Моих приглашениях»). Тумблер «Расшаренное приглашение»:
// выключен — ссылка одноразовая (сгорает на первом установленном ПК), включён — ею можно делиться, пока не отозвана
function invItem(v,author){const nw=Date.now()/1000,exp=v.exp&&nw>v.exp,full=v.multi&&v.max_uses&&v.uses>=v.max_uses,live=!v.revoked&&!exp&&!full&&(v.multi||!v.used_by),when=t=>t?new Date(t*1000).toLocaleString('ru-RU'):'';
 const lim=(v.exp?' <span class="mut">до '+esc(new Date(v.exp*1000).toLocaleDateString('ru-RU'))+'</span>':'');
 const st=(v.revoked?'отозвано':exp?'срок вышел':full?'лимит исчерпан: '+v.uses+' из '+v.max_uses:v.multi?'установок: '+v.uses+(v.max_uses?' из '+v.max_uses:''):v.used_by?'использовано: '+esc(v.used_host||v.used_by)+' <span class="mut">'+esc(v.used_by)+', '+esc(when(v.used_at))+'</span>':'<b>ждёт установки</b>')+lim;
 return `<tr class="${live?'':'invdead'}"><td><code class="invc">${esc(v.code)}</code></td><td>${esc(v.note)||'<span class="mut">—</span>'}</td><td>${v.multi?'расшаренное':'одноразовое'}</td><td>${st}</td>${author?`<td>${esc(v.user_name)}</td>`:''}<td class="mut">${esc(when(v.created_at))}</td>
 <td class="invb">${live?`<button data-iv="cp" data-v="${esc(v.link)}">Ссылка</button><button data-iv="cp" data-v="${esc(v.code)}">Код</button><button data-iv="rv" data-c="${esc(v.code)}">Отозвать</button>`:''}</td></tr>`}
function invBlock(g,items,author,gl,url){return `<div class="inv"><input class="invnote" maxlength="80" placeholder="Для кого (необязательно)">
 <label class="ck" title="Выключено — одноразовая ссылка"><input type="checkbox" class="invmulti"> Расшаренное приглашение</label><span class="invlim"><label title="0 — бессрочно">срок, дней <input type="number" class="invdays" min="0" max="3650" value="0" style="width:70px"></label> <label title="0 — без лимита" hidden>не больше ПК <input type="number" class="invmax" min="0" max="10000" value="0" style="width:70px"></label></span><button class="p" data-iv="mk" data-u="${esc(url)}">Создать приглашение</button>
 <div class="mut invh">Тумблер выключен — приглашение одноразовое: сгорает, как только по нему установится первый компьютер (переустановка на нём же работает), второй ПК в группу не попадёт. Включён — ссылкой можно делиться: установится кто угодно, пока приглашение не отозвано. Отзыв не убирает из группы уже установленные ПК.${gl?' <b>Сейчас ещё включены ссылки по названию группы (Настройки → Установщики) — по ним в группу может попасть любой.</b>':''}</div></div>
 ${items.length?`<div class="tw"><table class="invT"><thead><tr><th>Код</th><th>Для кого</th><th>Тип</th><th>Состояние</th>${author?'<th>Создал</th>':''}<th>Создано</th><th></th></tr></thead><tbody>${items.map(v=>invItem(v,author)).join('')}</tbody></table></div>`:'<p class="mut" style="margin:6px 0 0">Приглашений ещё нет</p>'}`}
async function invClick(e,after){const b=e.target.closest('button[data-iv]');if(!b)return false;
 if(b.dataset.iv=='cp'){try{await navigator.clipboard.writeText(b.dataset.v);toast('Скопировано')}catch(_){toast('Не удалось скопировать — выделите вручную')}return true}
 if(b.dataset.iv=='rv'){if(!confirm('Отозвать приглашение '+b.dataset.c+'? По нему больше никто не установится; уже установленные ПК останутся в группе.'))return true;
  const r=await fetch('/admin/api/invites/'+encodeURIComponent(b.dataset.c)+'/revoke',{method:'POST',headers:H});toast(r.ok?'Приглашение отозвано':'Ошибка '+r.status);await after();return true}
 if(b.dataset.iv=='mk'){const box=b.closest('.inv'),multi=box.querySelector('.invmulti').checked,note=box.querySelector('.invnote').value.trim(),days=+box.querySelector('.invdays').value||0,max_uses=multi?(+box.querySelector('.invmax').value||0):0;
  const r=await fetch(b.dataset.u,{method:'POST',headers:H,body:JSON.stringify({multi,note,days,max_uses})});const d=await r.json().catch(()=>({}));
  if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return true}
  let cp=false;try{await navigator.clipboard.writeText(d.link);cp=true}catch(_){}
  toast((multi?'Расшаренное':'Одноразовое')+' приглашение '+d.code+' создано'+(cp?', ссылка скопирована':''));await after();return true}
 return false}
function invRow(tr,d){tr.nextElementSibling?.classList.contains('invrow')&&tr.nextElementSibling.remove();const r=document.createElement('tr');r.className='invrow';r.dataset.n=d.group;
 r.innerHTML=`<td colspan="6">${invBlock(d.group,d.items||[],true,d.group_links,'/admin/api/groups/'+encodeURIComponent(d.group)+'/invite')}</td>`;tr.after(r)}
$('#gb').addEventListener('click',async e=>{const row=e.target.closest('tr.invrow');if(!row)return;
 await invClick(e,async()=>{const d=await api('/admin/api/groups/'+encodeURIComponent(row.dataset.n)+'/invite');if(d&&d.items)invRow(row.previousElementSibling,d)})});
$('#gb').addEventListener('click',async e=>{const b=e.target.closest('button[data-g]');if(!b)return;const n=b.dataset.n,g=GITEMS.find(x=>x.name==n)||{};
 if(b.dataset.g=='inv'){const tr=b.closest('tr'),nx=tr.nextElementSibling;if(nx&&nx.classList.contains('invrow')){nx.remove();return}
  const d=await api('/admin/api/groups/'+encodeURIComponent(n)+'/invite');if(d&&d.items)invRow(tr,d);return}
 if(b.dataset.g=='ren'){const v=prompt('Новое название группы «'+n+'»:',n);if(v&&v.trim()&&v.trim()!=n&&await gpost({name:v.trim(),old_name:n,note:g.note})){toast('Переименовано');grpTab();groups()}}
 if(b.dataset.g=='del'&&confirm('Удалить группу «'+n+'»? Пользователи и компьютеры останутся, но выйдут из группы.')){await api('/admin/api/groups/'+encodeURIComponent(n),{method:'DELETE',headers:H});toast('Удалено');grpTab();groups();load()}
 if(b.dataset.g=='mem')openGm(n)});
async function openGm(n,fromHist){if(!fromHist)navPush({tab:'grp',g:n});GM=n;$('#grpMain').hidden=true;$('#gm').hidden=false;$('#gmList').innerHTML='<div class="mut" style="padding:10px">Загрузка…</div>';crumbSet(n,1);await load();const ud=await api('/admin/api/users');USERS=ud.users;GSEL.u.clear();GSEL.d.clear();
 USERS.forEach(u=>{if((u.groups||[]).includes(n))GSEL.u.set(u.username,true)});all.forEach(x=>{if((x.groups||[]).includes(n))GSEL.d.set(x.id,true)});
 $('#gmName').textContent=n;$('#gmQ').value='';GT='u';document.querySelectorAll('#gm .tabs button').forEach(x=>x.classList.toggle('on',x.dataset.gt=='u'));renderGm();window.scrollTo(0,0)}
function renderGm(){const q=$('#gmQ').value.trim().toLowerCase();let rows;
 const C=(v,cls='')=>`<span class="c ${cls}" title="${esc(v)}">${esc(v)||'<span class="mut">—</span>'}</span>`;
 let head;
 if(GT=='u'){head=['Логин','Имя','Тип','Заметка','Также в группах'];
  rows=USERS.filter(u=>!q||[u.username,u.display_name,u.note].join(' ').toLowerCase().includes(q)).map(u=>{const note=u.note&&!/^из Active Directory/.test(u.note)?u.note:'',oth=(u.groups||[]).filter(g=>g!=GM).join(', ');
   const kind=(u.source=='ad'?`<span class="chip" title="Учётка из Active Directory${u.ad_manual?' (одобрена вручную)':''}">AD</span>`:'')+(u.is_admin?'<span class="chip">админ</span>':'');
   return `<label><input type="checkbox" value="${esc(u.username)}" ${GSEL.u.get(u.username)?'checked':''}><span class="c id" title="${esc(u.username)}">${esc(u.username)}</span>${C(u.display_name||'')}<span class="c">${kind||'<span class="mut">локальный</span>'}</span>${C(note)}${C(oth,'oth')}</label>`})}
 else{head=['ID','Компьютер','Пользователь','Заметка','Также в группах'];
  rows=all.filter(x=>x.source!='hbbs').filter(x=>!q||[x.id,x.hostname,x.username,x.note,x.person,x.person_ad,pcUsers(x).main].join(' ').toLowerCase().includes(q)).map(x=>{const oth=(x.groups||[]).filter(g=>g!=GM).join(', ');
   const pu=pcUsers(x).main,pn=x.person_ad||x.person||'';
   const who=pn||pu?`<span class="c" title="${esc(pn)}${pn&&pu?' — ':''}${pu?'учётка '+esc(pu):''}">${pn?esc(pn)+(pu?` <span class="mut">${esc(pu)}</span>`:''):esc(pu)}</span>`:C('');
   return `<label><input type="checkbox" value="${esc(x.id)}" ${GSEL.d.get(x.id)?'checked':''}><span class="c id">${esc(x.id)}</span>${C(x.hostname)}${who}${C(x.note)}${C(oth,'oth')}</label>`})}
 $('#gmList').className='dl '+GT;
 $('#gmList').innerHTML=rows.length?`<div class="gmh"><span></span>${head.map(h=>`<span>${h}</span>`).join('')}</div>`+rows.join(''):'<div class="mut" style="padding:10px">Ничего не найдено</div>';
 const cu=[...GSEL.u.values()].filter(Boolean).length,cd=[...GSEL.d.values()].filter(Boolean).length;$('#gmCnt').textContent='Выбрано: пользователей '+cu+', компьютеров '+cd}
$('#gmList').addEventListener('change',e=>{if(e.target.type=='checkbox'){GSEL[GT].set(e.target.value,e.target.checked);renderGm()}});
document.querySelectorAll('#gm .tabs button').forEach(b=>b.onclick=()=>{GT=b.dataset.gt;document.querySelectorAll('#gm .tabs button').forEach(x=>x.classList.toggle('on',x==b));renderGm()});
$('#gmQ').oninput=renderGm;
// Состав группы — область в разделе «Группы» (не окно поверх): путь «Группы › имя» в шапке, назад/вперёд — история браузера.
function gmHide(){if($('#gm').hidden)return;$('#gm').hidden=true;$('#grpMain').hidden=false;GM='';crumbSet('')}
function crumbSet(n,grp){$('#crumb').hidden=!n;$('#crumbG').textContent=n||'';$('#ttlBox').classList.toggle('crumbs',!!n);if(n)document.title='RDS · '+(grp?'группа '+n:n)}
// к списку групп: если пришли из списка — шаг назад по истории, иначе новый шаг
const gmClose=()=>{const st=history.state||{};if(st.g&&NAVI>0&&NAVPREV=='grp')history.back();else{gmHide();navPush({tab:'grp'});grpTab()}};
$('#gmCancel').onclick=gmClose;$('#ttl').onclick=()=>{if(SUBOPEN){$('#'+SUBOPEN).classList.remove('on');return}if(typeof SETSEC!='undefined'&&SETSEC){$('#setBtn').click();return}if(!$('#crumb').hidden)gmClose()};
$('#gmSave').onclick=async()=>{const users=[...GSEL.u].filter(([k,v])=>v).map(([k])=>k),devices=[...GSEL.d].filter(([k,v])=>v).map(([k])=>k);
 const r=await api('/admin/api/groups/'+encodeURIComponent(GM)+'/members',{method:'POST',headers:H,body:JSON.stringify({users,devices})});
 toast('Состав сохранён: пользователей '+r.users+', компьютеров '+r.devices);gmClose();grpTab();load();groups()};
let UM='';
const UMSEL=new Map();
async function openDevs(u){UM=u.username;await load();UMSEL.clear();all.forEach(x=>{if(x.owner==UM)UMSEL.set(x.id,true)});
 $('#umName').textContent=u.username;$('#umQ').value='';renderUm();$('#um').classList.add('on')}
function renderUm(){const q=$('#umQ').value.trim().toLowerCase();
 $('#umList').innerHTML=all.filter(x=>x.source!='hbbs').filter(x=>!q||[x.id,x.hostname,x.username,x.note].join(' ').toLowerCase().includes(q)).map(x=>
  `<label><input type="checkbox" value="${esc(x.id)}" ${UMSEL.get(x.id)?'checked':''}><span class="id">${esc(x.id)}</span><span>${esc(x.hostname)}</span>${x.owner&&x.owner!=UM?`<span class="own">сейчас у ${esc(x.owner)}</span>`:''}</label>`).join('')||'<div class="mut" style="padding:10px">Нет компьютеров</div>'}
$('#umList').addEventListener('change',e=>{if(e.target.type=='checkbox')UMSEL.set(e.target.value,e.target.checked)});
$('#umQ').oninput=renderUm;
const umClose=()=>$('#um').classList.remove('on');$('#umx').onclick=umClose;$('#umCancel').onclick=umClose;$('#um').onclick=e=>{if((e.target.id=='um'&&DOWN==e.target))umClose()};
document.addEventListener('keydown',e=>{if(e.key=='Escape')umClose()});
$('#umSave').onclick=async()=>{const ids=[...UMSEL].filter(([k,v])=>v).map(([k])=>k);
 const r=await api('/admin/api/users/'+encodeURIComponent(UM)+'/devices',{method:'POST',headers:H,body:JSON.stringify({ids})});
 umClose();toast('Назначено компьютеров: '+r.count);users();load()};
const MQ=matchMedia('(max-width:760px)');



// 1.0.18: срок и лимит — поля появляются при «Расшаренное приглашение»; срок есть и у одноразовых
$('#gb').addEventListener('change',e=>{if(!e.target.classList.contains('invmulti'))return;const box=e.target.closest('.inv'),l=box.querySelector('.invlim');l.hidden=false;box.querySelector('.invmax').closest('label').hidden=!e.target.checked});
