// RDS-панель, админка: вкладка «Группы»: заметки, приглашения, состав.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// заметка группы — прямо в таблице (поле как у устройств), сохраняется при выходе из поля / Enter
$('#gb').addEventListener('change',async e=>{const t=e.target;if(!t.classList.contains('gnote'))return;const n=t.dataset.n,g=GITEMS.find(x=>x.name==n);
 if(await gpost({name:n,note:t.value})){if(g)g.note=t.value;toast('Заметка сохранена')}});
$('#gb').addEventListener('keydown',e=>{if(e.key=='Enter'&&e.target.classList.contains('gnote'))e.target.blur()});
// приглашение: строка под группой (не всплывающее окно) — ссылка rd01/#группа и код для поля на rd01
function invRow(tr,d){tr.nextElementSibling?.classList.contains('invrow')&&tr.nextElementSibling.remove();const r=document.createElement('tr');r.className='invrow';r.dataset.n=d.group;
 r.innerHTML=`<td colspan="6"><div class="inv"><span class="mut">Ссылка</span> <code>${esc(d.link)}</code><button data-g="invcp" data-v="${esc(d.link)}">Копировать</button>
 <span class="mut">Код</span> <code class="invc">${esc(d.code)}</code><button data-g="invcp" data-v="${esc(d.code)}">Копировать</button><button data-g="invnew" data-n="${esc(d.group)}">Новый код</button>
 <div class="mut invh">Кто установит RustDesk по этой ссылке или введёт код на ${esc(d.link.split('/#')[0].replace(/^https?:\/\//,''))}, сразу попадёт в группу «${esc(d.group)}», а в «Устройствах» в столбце «Пригласил» будет ваше имя. Ссылка и код — ваши личные; у других пользователей свои. Новый код — старая ссылка и код перестают работать.${d.shared_code?' <b>У группы ещё действует общий код (до 1.0.13) — «Новый код» отключит и его.</b>':''}</div></div></td>`;
 tr.after(r)}
$('#gb').addEventListener('click',async e=>{const b=e.target.closest('button[data-g]');if(!b)return;const n=b.dataset.n,g=GITEMS.find(x=>x.name==n)||{};
 if(b.dataset.g=='inv'){const tr=b.closest('tr'),nx=tr.nextElementSibling;if(nx&&nx.classList.contains('invrow')){nx.remove();return}
  const d=await api('/admin/api/groups/'+encodeURIComponent(n)+'/invite');if(d&&d.code)invRow(tr,d);return}
 if(b.dataset.g=='invcp'){try{await navigator.clipboard.writeText(b.dataset.v);toast('Скопировано')}catch(_){toast('Не удалось скопировать — выделите вручную')}return}
 if(b.dataset.g=='invnew'){if(!confirm('Сделать новый код приглашения для «'+n+'»? Старый код перестанет работать.'))return;
  const r=await fetch('/admin/api/groups/'+encodeURIComponent(n)+'/invite',{method:'POST',headers:H});if(!r.ok){toast('Ошибка '+r.status);return}
  invRow(b.closest('tr').previousElementSibling,await r.json());toast('Новый код создан');return}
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


