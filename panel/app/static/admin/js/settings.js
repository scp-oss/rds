// RDS-панель, админка: окно «Настройки»: таймауты, плагины, домен, 2FA, копии, роли, AD, токены, хранилища.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---- «Настройки» (1.0.13): кнопка в меню открывает список разделов в рабочей области; раздел открывается там же,
// в заголовке — «Настройки › Раздел» (щелчок по «Настройки» или «назад» — снова список). Кнопки разделов — в скрытом #setBar.
const SETBAR=$('#setBar');
const SETDESC={sView:'Столбцы, плотность и порядок меню',sConn:'Прямое подключение, пароли клиентов',sAgent:'Строгий режим агентов, обязательная 2FA',
 ad:'Вход через Active Directory / FreeIPA, Kerberos, сопоставления групп',role:'Наборы прав для пользователей, групп и групп AD',sDict:'Локации и телефоны',
 sTime:'Длительность входа, 2FA, задания, копии — в одной таблице',sBk:'Расписание, шифрование, внешние хранилища',sPwr:'Задержки выключения и перезагрузки',sPlug:'Действия-плагины: загрузка, включение, удаление'};
let SETSEC='';
let SETSUB='',SETCRUMB='';
function setSync(){const on=document.querySelector('.tabs.main button.on'),inS=!!on&&SETBAR.contains(on);$('#setBtn').classList.toggle('on',inS);
 const sec=inS&&on.dataset.tab!='sets'?on.dataset.tab:'',sub=sec&&typeof SUBOPEN!='undefined'?SUBOPEN:'';
 SETSEC=sec;SETSUB=sub;
 if(!inS){if(SETCRUMB){if(!$('#crumb').hidden&&$('#crumbG').textContent===SETCRUMB&&!(typeof SUBOPEN!='undefined'&&SUBOPEN))crumbSet('');SETCRUMB=''}return}   // ушли из настроек в другой раздел — убрать «› раздел настроек» из шапки
 // заголовок — вне #col>main, поэтому правка не будит наблюдателя; меняем только при отличии
 const st=sec?(on.querySelector('span')||on).textContent:'',T=(id,v)=>{if($(id).textContent!==v)$(id).textContent=v};
 if(sub)T('#ttl',st);   // подстраница раздела (например, хранилища копий): «Резервные копии › …»
 else{T('#ttl','Настройки');if(sec){SETCRUMB=st;if($('#crumb').hidden||$('#crumbG').textContent!==st)crumbSet(st)}else if(!$('#crumb').hidden||$('#ttlBox').classList.contains('crumbs'))crumbSet('')}}
new MutationObserver(setSync).observe(document.querySelector('#col>main'),{subtree:true,attributes:true,attributeFilter:['class','hidden']});
function setList(){const ok=b=>b.dataset.tab!='sets'&&getComputedStyle(b).display!='none';
 $('#setList').innerHTML=[...SETBAR.querySelectorAll('button')].filter(ok).map(b=>`<button type="button" class="setli" data-st="${esc(b.dataset.tab)}"><i>${b.querySelector('i')?.textContent||''}</i><span><b>${esc((b.querySelector('span')||b).textContent)}</b><small>${esc(SETDESC[b.dataset.tab]||'')}</small></span><em>›</em></button>`).join('')}
$('#setList').addEventListener('click',e=>{const b=e.target.closest('[data-st]');if(b)SETBAR.querySelector('[data-tab="'+b.dataset.st+'"]')?.click()});
$('#setBtn').onclick=()=>{SETBAR.querySelector('[data-tab="sets"]').click();setList()};
// ---- Настройки → Таймауты и сроки
async function tmoTab(){await Promise.all([pwLoad(),bkLoad()])}
$('#tSave').onclick=async()=>{const n=id=>Math.round(+$(id).value);
 const b={session_ttl_h:n('#tSess'),elev_ttl_min:n('#tElev'),pin_dev_days:n('#tPin'),job_timeout_min:n('#jTmo'),pwr_shutdown_delay:n('#pwSd'),pwr_reboot_delay:n('#pwRd'),backup_every_h:n('#bkE'),backup_keep_days:n('#bkK')};
 const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify(b)});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}toast('Сроки сохранены');tmoTab()};
document.addEventListener('click',e=>{const a=e.target.closest('[data-go]');if(!a)return;e.preventDefault();document.querySelector('.tabs.main button[data-tab="'+a.dataset.go+'"]')?.click();document.querySelectorAll('.nav2 [data-go]').forEach(x=>x.classList.toggle('on',x===a))});
document.getElementById('nav').addEventListener('click',e=>{if(e.target.closest('button[data-tab]'))document.querySelectorAll('.nav2 [data-go]').forEach(x=>x.classList.remove('on'))});
// ---- Настройки → Плагины (управление: только администратор)
async function plTab(){let d;try{d=await api('/admin/api/plugins/all')}catch(_){return}const PN={windows:'Windows',linux:'Linux',mac:'macOS'};
 $('#plb').innerHTML=d.plugins.map(p=>`<tr><td><b>${esc(p.title)}</b> <span class="mut">${esc(p.id)}${p.version?' · v'+esc(p.version):''}</span>${p.desc?`<div class="mut" style="font-size:12px">${esc(p.desc)}</div>`:''}<div class="mut" style="font-size:11px">право: ${esc(p.perm||'Плагин «'+p.title+'»')} · sha256 ${esc(p.sha256.slice(0,12))}…</div></td>
 <td>${p.actions.map(a=>`${esc(a.title)} <span class="mut">(${a.platforms.map(x=>PN[x]).join(', ')})</span>`).join('<br>')}</td>
 <td>${p.source=='builtin'?'<span class="chip">встроенный</span>':`<span class="chip w">загружен</span><div class="mut" style="font-size:11px;word-break:break-all">${esc(p.origin||'')}</div>`}</td>
 <td>${p.enabled?'<span class="chip" style="color:var(--ok)">включён</span>':'<span class="chip">выключен</span>'}</td>
 <td><div class="acts"><button data-pl="src" data-id="${esc(p.id)}">Код</button><button class="${p.enabled?'':'p'}" data-pl="${p.enabled?'off':'on'}" data-id="${esc(p.id)}">${p.enabled?'Выключить':'Включить'}</button>${p.source=='upload'?`<button class="d" data-pl="del" data-id="${esc(p.id)}">✕</button>`:''}</div></td></tr>`).join('')||'<tr><td colspan="5" class="mut">Плагинов нет</td></tr>'}
$('#plUp').onclick=async()=>{const f=$('#plFile').files[0],url=$('#plUrl').value.trim();if(!f&&!url){toast('Выберите файл или вставьте ссылку');return}
 const body=f?{json_text:await f.text()}:{url};const r=await fetch('/admin/api/plugins/upload',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}$('#plFile').value='';$('#plUrl').value='';
 toast((d.updated?'Плагин обновлён':'Плагин загружен')+' и выключен — проверьте код и включите');plTab()};
$('#plb').addEventListener('click',async e=>{const b=e.target.closest('button[data-pl]');if(!b)return;const id=b.dataset.id,a=b.dataset.pl;
 if(a=='src'){const t=await (await fetch('/admin/api/plugins/'+encodeURIComponent(id)+'/source',{headers:H})).text();const el=$('#plSrc');el.textContent=t;el.hidden=false;el.scrollIntoView({behavior:'smooth'});return}
 if(a=='on'&&!confirm('Включить плагин «'+id+'»? Его сценарии смогут запускать пользователи с его правом — на ПК с правами SYSTEM/root.'))return;
 if(a=='del'&&!confirm('Удалить плагин «'+id+'»? Его задания в очереди отменятся.'))return;
 const r=a=='del'?await fetch('/admin/api/plugins/'+encodeURIComponent(id),{method:'DELETE',headers:H}):await fetch('/admin/api/plugins/'+encodeURIComponent(id)+'/state',{method:'POST',headers:H,body:JSON.stringify({enabled:a=='on'})});
 const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 toast({on:'Плагин включён',off:'Плагин выключен',del:'Плагин удалён'}[a]);plTab();plugLoad()});
// ---- плагины-действия (/admin/api/plugins; своё право у каждого)
// параметры действия: один вариант (кнопки) или несколько (галочки); vals — сохранённые значения (каталог ПО)
function ppHtml(params,vals){vals=vals||{};return (params||[]).map(x=>{const sv=vals[x.id],has=sv!=null&&sv!=='',sel=new Set((Array.isArray(sv)?sv:String(sv||'').split(',')).filter(Boolean));
 return `<fieldset class="ppar" data-p="${esc(x.id)}" data-t="${x.type=='multi'?'m':'o'}" style="border:1px solid var(--line);border-radius:10px;margin:0 0 10px;padding:8px 12px"><legend style="padding:0 6px;font-weight:500">${esc(x.title)}</legend>
  ${x.hint?`<div class="mut" style="font-size:12px;margin:0 0 6px">${esc(x.hint)}</div>`:''}<div style="display:flex;flex-wrap:wrap;gap:6px 16px">${x.items.map((v,k)=>`<label style="display:flex;gap:6px;align-items:center;cursor:pointer"><input type="${x.type=='multi'?'checkbox':'radio'}" name="pp_${esc(x.id)}" value="${esc(v.id)}" ${(has?sel.has(String(v.id)):(x.type=='multi'?v.on:(v.on||(!x.items.some(y=>y.on)&&k==0))))?'checked':''}>${esc(v.title||v.id)}</label>`).join('')}</div></fieldset>`}).join('')}
function ppRead(root){const params={};let bad='';root.querySelectorAll('.ppar').forEach(f=>{const v=[...f.querySelectorAll('input:checked')].map(i=>i.value);if(!v.length)bad=f.querySelector('legend').textContent;params[f.dataset.p]=f.dataset.t=='m'?v:(v[0]||'')});return [params,bad]}
// плагин узнаёт свою программу в «Установленное ПО» (inventory.match) → метка «плагин» и удаление его действием
function plugInv(name){for(const p of PLUG){const iv=p.inventory;if(!iv)continue;let ok=false;try{ok=new RegExp(iv.match).test(name)}catch(_){}if(ok){const a=p.actions.find(x=>x.id==iv.action);if(a)return {p,a}}}return null}
let PLUG=[];const PLUI=new Set();async function plugLoad(){try{PLUG=(await api('/admin/api/plugins')).plugins||[]}catch(_){PLUG=[]}
 PLUG.filter(p=>p.ui&&!PLUI.has(p.id)).forEach(p=>{PLUI.add(p.id);const sc=document.createElement('script');sc.src='/admin/api/plugins/'+encodeURIComponent(p.id)+'/ui.js';document.body.appendChild(sc)});   // плагины интерфейса: свой код в админке
 if(typeof pKinds=='function'&&!$('#pId').value)pKinds($('#pKind').value);if(typeof invRender=='function')invRender();
 $('#bulkPlug').innerHTML=PLUG.flatMap(p=>p.actions.map(a=>`<button class="${a.danger?'d':''}" data-plug="${esc(p.id)}/${esc(a.id)}" title="${esc(p.title)}: ${esc(a.title)} на выбранных ПК">${esc(a.title)}</button>`)).join('')}
function plugActs(field,id){const p=PLUG.find(x=>x.field==field);if(!p)return'';return `<span class="plugacts">${p.actions.map(a=>`<button class="${a.danger?'d':''}" data-plug="${esc(p.id)}/${esc(a.id)}" data-id="${esc(id)}">${esc(a.title)}</button>`).join('')}</span>`}
document.addEventListener('click',async e=>{const b=e.target.closest('button[data-plug]');if(!b)return;const [pid,aid]=b.dataset.plug.split('/'),p=PLUG.find(x=>x.id==pid),a=p&&p.actions.find(x=>x.id==aid);if(!a)return;
 const ids=b.dataset.ids?b.dataset.ids.split(','):b.dataset.id?[b.dataset.id]:[...SEL];if(!ids.length){toast('Выберите компьютеры');return}
 if(b.closest('#hwm'))$('#hwm').classList.remove('on');
 const names=ids.map(i=>{const x=all.find(y=>y.id==i)||{};return x.hostname||i}).slice(0,10).join(', ')+(ids.length>10?' …':'');
 const run=async params=>{const r=await fetch('/admin/api/plugins/'+pid+'/'+aid,{method:'POST',headers:H,body:JSON.stringify({ids,params})});const d=await r.json().catch(()=>({}));
  if(!r.ok){toast(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||'Ошибка '+r.status);return false}
  toast(`${a.title}: задание отправлено на ${d.queued} ПК`+(d.skipped&&d.skipped.length?` · нет сценария для ОС: ${d.skipped.slice(0,3).join(', ')}`:'')+' — агент выполнит в течение минуты');return true};
 if(!(a.params||[]).length){if(!confirm((a.confirm||a.title+'?')+'\n\nКомпьютеры ('+ids.length+'): '+names))return;run({});return}
 // параметры действия: один вариант (кнопки) или несколько (галочки)
 $('#dpc').innerHTML=`<h3>${esc(p.title)}: ${esc(a.title)}</h3><p class="sub">${esc(a.confirm||'')}${a.confirm?'<br>':''}Компьютеры (${ids.length}): ${esc(names)}</p>
 ${ppHtml(a.params)}
 <div class="row"><button id="dpNo">Отмена</button><button class="${a.danger?'d':'p'}" id="ppGo" type="button">Запустить</button></div>`;$('#dpm').classList.add('on');
 $('#ppGo').onclick=async ev=>{const [params,bad]=ppRead($('#dpc'));if(bad){toast('Выберите: '+bad);return}ev.target.disabled=true;if(await run(params))$('#dpm').classList.remove('on');else ev.target.disabled=false}});

// вход через домен (Kerberos): keytab, включение, состояние
async function krbLoad(){let d;try{d=await api('/admin/api/kerberos')}catch(_){return}const need='HTTP/'+d.host+'@'+d.realm,has=(d.principals||[]).includes(need);
 document.querySelectorAll('.krbH').forEach(x=>x.textContent=d.host);document.querySelectorAll('.krbR').forEach(x=>x.textContent=d.realm||'ДОМЕН');
 $('#krbOn').checked=!!d.on;$('#krbDel').hidden=!d.keytab;
 $('#krbSt').innerHTML=(d.keytab?`Keytab: ${(d.principals||[]).map(p=>`<code>${esc(p)}</code>`).join(', ')}`+(has?'':` <span class="chip w" title="Нет ключа для адреса этой панели">нет ${esc(need)}</span>`):'Keytab не загружен')+
  ` · вход через домен ${d.on?'<b>включён</b>':'выключен'} · ПИН задан у ${d.pins}, запомненных браузеров ${d.devices}`}
async function krbPost(b,okMsg){const r=await fetch('/admin/api/kerberos',{method:'POST',headers:H,body:JSON.stringify(b)});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);krbLoad();return false}toast(okMsg);krbLoad();return true}
$('#krbFile').onchange=async e=>{const f=e.target.files[0];if(!f)return;const b=new Uint8Array(await f.arrayBuffer());let s='';b.forEach(x=>s+=String.fromCharCode(x));
 await krbPost({keytab_b64:btoa(s)},'Keytab загружен');e.target.value=''};
$('#krbOn').onchange=e=>krbPost({on:e.target.checked},e.target.checked?'Вход через домен включён':'Вход через домен выключен');
$('#krbDel').onclick=()=>{if(confirm('Удалить keytab? Вход через домен выключится, ПИН пользователей сохранятся.'))krbPost({delete_keytab:true},'Keytab удалён')};
async function adLoad(){krbLoad();const d=await api('/admin/api/ad');$('#adKind').value=d.kind||'ad';$('#adUrl').value=d.url;$('#adBase').value=d.base_dn;$('#adBind').value=d.bind_user;$('#adPw').value=d.bind_pw;
 $('#adAdm').value=d.admin_group;$('#adPre').value=d.group_prefix;$('#adOn').checked=d.enabled=='1';$('#adOut').textContent=d.users?('Пользователей из AD в панели: '+d.users):''}
const adBody=()=>({kind:$('#adKind').value,url:$('#adUrl').value.trim(),base_dn:$('#adBase').value.trim(),bind_user:$('#adBind').value.trim(),bind_pw:$('#adPw').value,admin_group:$('#adAdm').value.trim(),group_prefix:$('#adPre').value,enabled:$('#adOn').checked});
$('#adf').onsubmit=async e=>{e.preventDefault();const r=await fetch('/admin/api/ad',{method:'POST',headers:H,body:JSON.stringify(adBody())});toast(r.ok?'Сохранено':'Ошибка '+r.status);if(r.ok)adLoad()};
$('#adTest').onclick=async()=>{$('#adOut').textContent='Проверяю…';const r=await fetch('/admin/api/ad/test',{method:'POST',headers:H,body:JSON.stringify({...adBody(),login:$('#adTL').value.trim(),password:$('#adTP').value})});
 const d=await r.json().catch(()=>({}));$('#adOut').innerHTML=stepsHtml(r.ok?(d.steps||[]):['✗ '+(d.detail||('Ошибка '+r.status))]);$('#adTP').value=''};
const vt=v=>((String(v||'').match(/\d+/g))||['0']).slice(0,4).map(Number);
function vlt(a,b){const x=vt(a),y=vt(b);for(let i=0;i<Math.max(x.length,y.length);i++){const p=x[i]||0,q=y[i]||0;if(p!=q)return p<q}return false}
function osIcon(o){const s=String(o||'').toLowerCase();
 if(/windows/.test(s))return '<svg viewBox="0 0 24 24" aria-label="Windows"><path fill="#1e88e5" d="M3 5.5 10.5 4.4v7H3zM11.5 4.3 21 3v8.4h-9.5zM3 12.6h7.5v7L3 18.5zM11.5 12.6H21V21l-9.5-1.3z"/></svg>';
 if(/mac/.test(s))return '<svg viewBox="0 0 24 24" aria-label="macOS"><path fill="currentColor" d="M16.4 12.6c0-2.4 2-3.6 2.1-3.6-1.1-1.7-2.9-1.9-3.5-1.9-1.5-.2-2.9.9-3.6.9-.8 0-1.9-.9-3.1-.8-1.6 0-3.1.9-3.9 2.4-1.7 2.9-.4 7.2 1.2 9.6.8 1.2 1.7 2.5 3 2.4 1.2 0 1.6-.8 3.1-.8s1.8.8 3.1.8c1.3 0 2.1-1.2 2.9-2.3.9-1.3 1.3-2.6 1.3-2.7-.1 0-2.6-1-2.6-4zM14 5.5c.7-.8 1.1-1.9 1-3-1 0-2.1.7-2.8 1.5-.6.7-1.2 1.8-1 2.9 1 .1 2.1-.6 2.8-1.4z"/></svg>';
 if(/linux|debian|ubuntu|astra|alt|centos|rocky|alma|fedora|suse|arch|redos|mint/.test(s))return '<span class="lx" aria-label="Linux">🐧</span>';
 return '<span class="mut">—</span>'}

// ---------------- двухфакторная защита своего входа (TOTP: Google Authenticator, Яндекс Ключ, Aegis, 1Password…)
async function srvClock(){try{const t0=Date.now(),d=await api('/api/time'),t1=Date.now(),df=Math.round((d.t*1000-(t0+t1)/2)/1000);
 return '<p class="mut" style="margin:8px 0 0">Время сервера: '+new Date(d.t*1000).toLocaleTimeString('ru-RU')+(Math.abs(df)>=20?' — <b style="color:var(--err)">расходится с этим устройством на '+Math.abs(df)+' с</b>':' (совпадает с этим устройством)')+'</p>'}catch(_){return''}}
async function tfaOpen(){const c=$('#tfac');let s;try{s=await api('/admin/api/me/2fa')}catch(e){toast('Ошибка');return}
 if(s.on){c.innerHTML='<h3>Двухфакторная защита включена</h3><p class="mut">При входе в панель нужен код из приложения. Чтобы выключить, введите текущий код.</p><div class="adf"><label>Код из приложения<input type="text" id="tfaCode" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label><button class="d" id="tfaOff" type="button">Выключить 2FA</button></div>'}
 else c.innerHTML='<h3>Двухфакторная защита</h3><p class="mut">Кроме пароля, при входе понадобится 6-значный код из приложения на телефоне. Даже если пароль украдут, без телефона в панель не войти.</p><button class="p" id="tfaGo" type="button">Включить</button>';
 c.insertAdjacentHTML('beforeend',await srvClock());$('#tfam').classList.add('on')}
$('#tfaBtn').onclick=()=>{sideClose();tfaOpen()};
// ---------------- аватарки (1.0.17): клик по имени в шапке
function ava(n,v,d){if(v)return `<img class="ava" src="/admin/api/avatar/${encodeURIComponent(n)}?v=${v}" alt="">`;
 const s=String(d||n||'?').trim(),i=(s.split(/\s+/).slice(0,2).map(w=>w[0]).join('')||'?').toUpperCase();let h=0;for(const ch of n||'')h=(h*31+ch.charCodeAt(0))%360;
 return `<span class="ava" style="background:hsl(${h} 55% 45%)">${esc(i)}</span>`}
function avaOpen(){const c=$('#mypwc'),ad=ME.source=='ad';
 c.innerHTML=`<h3>Аватарка</h3><div style="display:flex;gap:16px;align-items:center;margin:8px 0 12px"><span class="avaBig">${ava(ME.username,ME.avatar,ME.display_name)}</span><div style="display:grid;gap:8px">
  <label class="btn" style="cursor:pointer"><input type="file" id="avaF" accept="image/jpeg,image/png,image/webp" hidden>📷 Загрузить своё фото</label>${ME.avatar?'<button id="avaD">Убрать</button>':''}</div></div>
  <p class="mut">${ad?'Вы входите учётной записью домена: фото берётся из домена (AD — thumbnailPhoto, FreeIPA — jpegPhoto) при каждом входе.'+(ME.avatar_src=='ad'?' Сейчас стоит фото из домена.':' В домене фото нет — можно загрузить своё.')+' Загруженное своё заменится фото из домена при следующем входе, если оно там появится.':'Картинка уменьшается до 128×128 и видна другим пользователям панели.'}</p>`;
 $('#mypwm').classList.add('on')}
$('#meName').style.cursor='pointer';$('#meName').addEventListener('click',avaOpen);
$('#mypwm').addEventListener('change',async e=>{if(e.target.id!='avaF'||!e.target.files[0])return;const f=e.target.files[0];
 const img=await createImageBitmap(f).catch(()=>null);if(!img){toast('Не удалось открыть картинку');return}
 const S=128,cv=document.createElement('canvas');cv.width=cv.height=S;const k=Math.max(S/img.width,S/img.height),w=img.width*k,h=img.height*k;
 cv.getContext('2d').drawImage(img,(S-w)/2,(S-h)/2,w,h);const data=cv.toDataURL('image/jpeg',.88);
 const r=await fetch('/admin/api/me/avatar',{method:'POST',headers:H,body:JSON.stringify({data})});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(d.detail||'Ошибка '+r.status);return}ME.avatar=d.avatar;ME.avatar_src='own';$('#meName').innerHTML=ava(ME.username,ME.avatar,ME.display_name)+' '+esc(ME.display_name||ME.username)+(ADM?' · администратор':'');avaOpen();toast('Аватарка обновлена')});
$('#mypwm').addEventListener('click',async e=>{if(e.target.id!='avaD')return;const r=await fetch('/admin/api/me/avatar',{method:'DELETE',headers:H});
 if(r.ok){ME.avatar=0;ME.avatar_src='';$('#meName').innerHTML=ava(ME.username,0,ME.display_name)+' '+esc(ME.display_name||ME.username)+(ADM?' · администратор':'');avaOpen()}});
// ---------------- смена своего пароля («Мой вход»)
function mypwOpen(){const c=$('#mypwc');
 if(ME&&ME.source=='ad'){c.innerHTML='<h3>Смена пароля</h3><p class="mut">Вы входите учётной записью Active Directory — пароль меняется в домене (Ctrl+Alt+Del → «Изменить пароль»), панель сразу примет новый.</p>';$('#mypwm').classList.add('on');return}
 c.innerHTML='<h3>Смена пароля</h3><p class="mut">После смены другие входы в панель и в RustDesk под вашей учёткой завершатся — войдите там заново.</p><form class="adf" id="mypwf" autocomplete="off" style="display:grid;gap:10px"><input type="text" autocomplete="username" value="'+esc(ME?ME.username:'')+'" hidden>'
  +'<label>Текущий пароль<input type="password" id="mypwOld" autocomplete="current-password" required></label>'
  +'<label>Новый пароль<span class="pwrow"><input type="text" id="mypwNew" autocomplete="off" spellcheck="false" minlength="8" required placeholder="мин. 8 символов"><button type="button" id="mypwGen" title="Сгенерировать">🎲</button><button type="button" id="mypwCp" title="Копировать">📋</button></span></label>'
  +'<button class="p" type="submit">Сменить пароль</button></form>';
 $('#mypwGen').onclick=async()=>{try{$('#mypwNew').value=(await api('/admin/api/gen-password')).password}catch(_){}};$('#mypwCp').onclick=()=>{const v=$('#mypwNew').value;if(v)pwCopy(v)};
 $('#mypwf').onsubmit=async e=>{e.preventDefault();const r=await fetch('/admin/api/me/password',{method:'POST',headers:H,body:JSON.stringify({old:$('#mypwOld').value,new:$('#mypwNew').value})});let d={};try{d=await r.json()}catch(_){}
  if(!r.ok){toast(d.detail||('Ошибка '+r.status));return}c.innerHTML='<h3>Пароль изменён</h3><p class="mut">Новый пароль действует для панели и для входа в RustDesk.</p>'};
 $('#mypwm').classList.add('on');setTimeout(()=>$('#mypwOld').focus(),50)}
$('#mypwBtn').onclick=()=>{sideClose();setTimeout(mypwOpen,0)};   // после paneOff() из nav.js
$('#mypwx').onclick=()=>$('#mypwm').classList.remove('on');
$('#tfax').onclick=()=>$('#tfam').classList.remove('on');
$('#tfac').addEventListener('click',async e=>{const c=$('#tfac');
 if(e.target.id=='tfaGo'){const r=await fetch('/admin/api/me/2fa/setup',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));if(!r.ok){toast(d.detail||'Ошибка '+r.status);return}
  c.innerHTML='<h3>Включение 2FA</h3><p class="mut">1. Отсканируйте QR-код приложением-аутентификатором (или введите ключ вручную).</p>'+(d.qr_svg?'<div style="background:#fff;display:inline-block;padding:6px;border-radius:8px">'+d.qr_svg+'</div>':'')+
  '<p style="word-break:break-all"><span class="mut">Ключ:</span> <code>'+esc(d.secret.replace(/(.{4})/g,'$1 ').trim())+'</code></p><p class="mut">2. Введите код, который показало приложение.</p><div class="adf"><label>Код из приложения<input type="text" id="tfaCode" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label><button class="p" id="tfaOn" type="button">Подтвердить и включить</button></div>';
  $('#tfaCode').focus();return}
 if(e.target.id=='tfaOn'||e.target.id=='tfaOff'){const on=e.target.id=='tfaOn';const r=await fetch('/admin/api/me/2fa/'+(on?'enable':'disable'),{method:'POST',headers:H,body:JSON.stringify({code:$('#tfaCode').value})});const d=await r.json().catch(()=>({}));
  if(!r.ok){toast(d.detail||'Ошибка '+r.status);return}if($('#tfam').classList.contains('pane'))setTimeout(tfaOpen,300);else $('#tfam').classList.remove('on');toast(on?'Двухфакторная защита включена. Другие сессии завершены.':'Двухфакторная защита выключена')}});

$('#isp').onchange=async e=>{const on=e.target.checked;try{await api('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({isp_lookup:on})})}catch(_){e.target.checked=!on;toast('Ошибка');return}
 toast(on?'Провайдер по IP: база загружается, через минуту появится в списке':'Определение провайдера выключено');if(on){setTimeout(()=>{load();pwLoad()},20000);setTimeout(()=>{load();pwLoad()},60000)}else load()};
 $('#a2fa').onchange=async e=>{const on=e.target.checked;const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({admin_2fa_required:on})});const d=await r.json().catch(()=>({}));
 if(!r.ok){e.target.checked=!on;toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}toast(on?'Теперь опасные действия доступны только администраторам с 2FA':'Требование 2FA выключено')};
$('#dlMe').addEventListener('click',async e=>{e.preventDefault();const href=e.currentTarget.href;try{const s=await api('/admin/api/me/elev');if(!s.elevated&&!await window.rdsElevate())return}catch(_){return}location.href=href});
$('#alogBtn').onclick=async()=>{sideClose();let d;try{d=await api('/admin/api/adminlog')}catch(_){toast('Ошибка');return}
 $('#alogb').innerHTML=d.events.map(x=>'<tr><td class="mut">'+esc(new Date(x.ts*1000).toLocaleString('ru-RU'))+'</td><td>'+esc(x.username)+'</td><td class="mut">'+esc(x.ip)+'</td><td>'+(x.ok?'':'<b style="color:var(--err)">✗</b> ')+esc(x.action)+'</td><td class="mut">'+esc(x.target)+'</td></tr>').join('')||'<tr><td colspan="5" class="mut">Пусто</td></tr>';
 $('#alogm').classList.add('on')};
$('#alogx').onclick=()=>$('#alogm').classList.remove('on');
$('#clogBtn').onclick=async()=>{sideClose();let d;try{d=await api('/admin/api/audit')}catch(_){toast('Ошибка');return}
 $('#clogb').innerHTML=d.events.map(x=>'<tr><td class="mut">'+esc(new Date(x.ts*1000).toLocaleString('ru-RU'))+'</td><td>'+esc(x.hostname||'')+' <span class="mut">'+esc(x.id||'')+'</span></td><td>'+esc(x.peer_name||'')+' <span class="mut">'+esc(x.peer_id||'')+'</span></td><td class="mut">'+esc(x.ip||'')+'</td><td>'+esc(x.action||x.kind||'')+'</td></tr>').join('')||'<tr><td colspan="5" class="mut">Пусто</td></tr>';
 $('#clogm').classList.add('on')};
$('#clogx').onclick=()=>$('#clogm').classList.remove('on');
async function minvDraw(){let d;try{d=await api('/admin/api/my/invites')}catch(_){toast('Ошибка');return false}
 $('#minvb').innerHTML=(d.invites||[]).map(v=>`<div style="padding:10px 0;border-bottom:1px solid var(--line)"><h4 style="margin:0 0 6px">${esc(v.group)}</h4>${invBlock(v.group,v.items||[],false,v.group_links,'/admin/api/my/invites/'+encodeURIComponent(v.group))}</div>`).join('')||'<p class="mut">Вы не состоите ни в одной группе</p>';
 $('#minvb').insertAdjacentHTML('afterbegin','<p class="mut" style="margin:0 0 8px">Компьютер, установленный по вашему приглашению, в панели помечается «Пригласил: '+esc(ME.display_name||ME.username)+'».</p>');return true}
$('#minvBtn').onclick=async()=>{sideClose();if(await minvDraw())$('#minvm').classList.add('on')};
$('#minvx').onclick=()=>$('#minvm').classList.remove('on');
$('#minvb').addEventListener('click',e=>invClick(e,minvDraw));

// ---------------- резервные копии базы: настройки и состояние (копии делает служба на сервере каждые 15 мин по расписанию)
const fmtSz=b=>b>=1073741824?(b/1073741824).toFixed(1)+' ГБ':b>=1048576?(b/1048576).toFixed(1)+' МБ':Math.max(1,Math.round(b/1024))+' КБ';
async function bkLoad(){try{const d=await api('/admin/api/backups');$('#bkE').value=d.backup_every_h;$('#bkD').value=d.backup_dir;$('#bkK').value=d.backup_keep_days;$('#bkM').value=d.backup_max_mb;
 const last=d.files[0],st=d.status;let t='Копий: '+d.count+(d.count?', всего '+fmtSz(d.total):'')+'.';
 if(last)t+=' Последняя: '+new Date(last.ts*1000).toLocaleString('ru-RU')+' ('+fmtSz(last.size)+').';
 if(d.real_dir)t+=' Каталог: '+d.real_dir+(d.free!=null?', свободно '+fmtSz(d.free):'')+'.';if(d.warn)t+=' ⚠ '+d.warn+' — копии идут в каталог по умолчанию.';
 if(st&&!st.ok)t+=' ⚠ Последний запуск с ошибкой: '+(st.error||'')+'.';if(d.pending)t+=' Ждёт выполнения копия вне расписания (до 15 мин).';$('#bkInfo').textContent=t}catch(_){}}
$('#bkSave').onclick=async()=>{const b={backup_dir:$('#bkD').value.trim(),backup_every_h:Math.round(+$('#bkE').value),backup_keep_days:Math.round(+$('#bkK').value),backup_max_mb:Math.round(+$('#bkM').value)};
 const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify(b)});const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 toast('Сохранено: '+d.backup_dir+', копия раз в '+d.backup_every_h+' ч, хранить '+d.backup_keep_days+' дн., не больше '+d.backup_max_mb+' МБ');bkLoad()};
$('#bkNow').onclick=async()=>{const r=await fetch('/admin/api/backups/now',{method:'POST',headers:H});toast(r.ok?'Копия будет сделана в течение 15 минут':'Ошибка '+r.status);bkLoad()};
if(typeof ADM!=='undefined')setTimeout(()=>{if(ADM)bkLoad()},1500);


// ---------------- шаблоны прав (роли)
let ROLES=[],PKEYS={};
async function rolesLoad(){try{const d=await api('/admin/api/roles');ROLES=d.roles;PKEYS=d.perm_keys}catch(_){}}
const roleTitle=n=>(ROLES.find(r=>r.name==n)||{}).title||n;
function roleOpts(cur,withAdmin){return '<option value="">— без шаблона —</option>'+ROLES.filter(r=>withAdmin||r.name!='admin').map(r=>`<option value="${esc(r.name)}" ${r.name==cur?'selected':''}>${esc(r.title)}</option>`).join('')}
function roleSel(kind,key,cur,withAdmin){return `<select class="rsel" data-k="${kind}" data-n="${esc(key)}">${roleOpts(cur,withAdmin)}</select>`}
async function roleTab(){await rolesLoad();const K=Object.keys(PKEYS);
 $('#roleHd').innerHTML='<th>Шаблон</th>'+K.map(k=>`<th style="font-size:11px" title="${esc(PKEYS[k])}">${esc(PKEYS[k])}</th>`).join('')+'<th>Где назначен</th><th></th>';
 $('#roleB').innerHTML=ROLES.map(r=>{const adm=r.name=='admin';return `<tr data-r="${esc(r.name)}"><td><input type="text" class="rtitle" value="${esc(r.title)}" ${adm?'disabled':''} style="width:100%;min-width:130px">${r.builtin?' <span class="chip">встроенный</span>':''}</td>`+
  K.map(k=>`<td style="text-align:center"><input type="checkbox" class="rp" value="${k}" ${adm||r.perms.includes(k)||r.perms.includes('*')?'checked':''} ${adm?'disabled':''}></td>`).join('')+
  `<td class="mut">польз.: ${r.users}, групп: ${r.groups}, AD: ${r.ad_maps}</td><td><div class="acts">${adm?'<span class="mut">все права</span>':`<button class="p" data-ra="save">Сохранить</button>`}${r.builtin?'':`<button class="d" data-ra="del">✕</button>`}</div></td></tr>`}).join('')}
$('#roleB').addEventListener('click',async e=>{const b=e.target.closest('button[data-ra]');if(!b)return;const tr=b.closest('tr'),n=tr.dataset.r;
 if(b.dataset.ra=='save'){const body={name:n,title:tr.querySelector('.rtitle').value.trim(),perms:[...tr.querySelectorAll('.rp:checked')].map(x=>x.value)};
  const r=await fetch('/admin/api/roles',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));toast(r.ok?'Шаблон сохранён':(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));roleTab()}
 if(b.dataset.ra=='del'&&confirm('Удалить шаблон «'+roleTitle(n)+'»? У пользователей, групп и сопоставлений AD он будет снят.')){const r=await fetch('/admin/api/roles/'+encodeURIComponent(n),{method:'DELETE',headers:H});toast(r.ok?'Удалён':'Ошибка '+r.status);roleTab()}});
$('#roleNew').onclick=async()=>{const t=prompt('Название нового шаблона (права отметите в таблице):');if(!t||!t.trim())return;
 const r=await fetch('/admin/api/roles',{method:'POST',headers:H,body:JSON.stringify({title:t.trim(),perms:['hw']})});const d=await r.json().catch(()=>({}));toast(r.ok?'Шаблон создан — отметьте права и нажмите «Сохранить»':(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));roleTab()};
// назначение шаблона пользователю / группе (выпадающий список в строке)
document.addEventListener('change',async e=>{const s=e.target.closest('select.rsel');if(!s)return;const n=s.dataset.n,role=s.value;
 const url=s.dataset.k=='urole'?'/admin/api/users/role':'/admin/api/groups/'+encodeURIComponent(n)+'/role';const body=s.dataset.k=='urole'?{users:[n],role}:{role};
 const r=await fetch(url,{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));toast(r.ok?'Шаблон назначен':(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));
 if(s.dataset.k=='urole')users();else grpTab()});
// массовое назначение пользователям
function ubSel(){const n=document.querySelectorAll('#ub .usel:checked').length;$('#ubN').textContent=n?'Выбрано: '+n:'Отметьте пользователей, чтобы назначить шаблон сразу нескольким';$('#ubRole').innerHTML=roleOpts('',true)}
$('#ub').addEventListener('change',e=>{if(e.target.classList.contains('usel'))ubSel()});
$('#ubAll').onchange=e=>{document.querySelectorAll('#ub .usel').forEach(x=>x.checked=e.target.checked);ubSel()};
$('#ubApply').onclick=async()=>{const us=[...document.querySelectorAll('#ub .usel:checked')].map(x=>x.value);if(!us.length){toast('Никто не выбран');return}
 const role=$('#ubRole').value;if(!confirm('Назначить шаблон «'+(role?roleTitle(role):'без шаблона')+'» пользователям: '+us.length+'?'))return;
 const r=await fetch('/admin/api/users/role',{method:'POST',headers:H,body:JSON.stringify({users:us,role})});const d=await r.json().catch(()=>({}));toast(r.ok?'Назначено: '+d.n:(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));$('#ubAll').checked=false;users()};
setTimeout(()=>{if(typeof ADM!=='undefined'&&ADM)rolesLoad().then(ubSel)},1200);
// AD: сопоставления и очередь одобрения
async function amLoad(){await rolesLoad();let d;try{d=await api('/admin/api/ad/maps')}catch(_){return}
 $('#amRole').innerHTML=roleOpts('',true);$('#adAppr').checked=!!d.approval;
 $('#amB').innerHTML=d.maps.map(m=>`<tr><td class="id">${esc(m.ad_group)}</td><td>${m.panel_groups.map(g=>`<span class="chip">${esc(g)}</span>`).join('')||'<span class="mut">—</span>'}</td><td>${m.role?esc(roleTitle(m.role)):'<span class="mut">—</span>'}</td><td><div class="acts"><button data-am="edit" data-i="${m.id}">Изменить</button><button class="d" data-am="del" data-i="${m.id}">✕</button></div></td></tr>`).join('')||'<tr><td colspan="4" class="mut">Сопоставлений нет</td></tr>';
 AMAPS=d.maps;$('#apN').textContent=d.pending.length?'('+d.pending.length+')':'';
 $('#apB').innerHTML=d.pending.map(p=>`<tr data-u="${esc(p.username)}"><td class="id">${esc(p.username)}</td><td>${esc(p.display_name||'')}</td><td>${p.ad_groups.map(g=>`<span class="chip">${esc(g)}</span>`).join('')||'<span class="mut">—</span>'}</td><td class="mut">${new Date(p.ts*1000).toLocaleString('ru-RU')}${p.attempts>1?' ('+p.attempts+' попыт.)':''}</td><td><select class="apRole">${roleOpts('operator',true)}</select></td><td><input type="text" class="apGrp" placeholder="Офис, Склад" style="min-width:140px"></td><td><div class="acts"><button class="p" data-ap="approve">Разрешить</button><button class="d" data-ap="reject">Отклонить</button></div></td></tr>`).join('')||'<tr><td colspan="7" class="mut">Никто не ждёт</td></tr>'}
let AMAPS=[];
$('#amf').onsubmit=async e=>{e.preventDefault();const body={id:+$('#amId').value||undefined,ad_group:$('#amAd').value.trim(),panel_groups:$('#amPg').value.split(',').map(s=>s.trim()).filter(Boolean),role:$('#amRole').value};
 const r=await fetch('/admin/api/ad/maps',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 $('#amf').reset();$('#amId').value='';toast('Сопоставление сохранено');amLoad();groups()};
$('#amB').addEventListener('click',async e=>{const b=e.target.closest('button[data-am]');if(!b)return;const m=AMAPS.find(x=>x.id==b.dataset.i);if(!m)return;
 if(b.dataset.am=='edit'){$('#amId').value=m.id;$('#amAd').value=m.ad_group;$('#amPg').value=m.panel_groups.join(', ');$('#amRole').value=m.role;$('#amAd').focus()}
 if(b.dataset.am=='del'&&confirm('Удалить сопоставление «'+m.ad_group+'»? Его участники потеряют эти права при следующем входе.')){const r=await fetch('/admin/api/ad/maps/'+m.id,{method:'DELETE',headers:H});toast(r.ok?'Удалено':'Ошибка '+r.status);amLoad()}});
$('#apB').addEventListener('click',async e=>{const b=e.target.closest('button[data-ap]');if(!b)return;const tr=b.closest('tr'),u=tr.dataset.u;
 const body=b.dataset.ap=='reject'?{action:'reject'}:{action:'approve',role:tr.querySelector('.apRole').value,groups:tr.querySelector('.apGrp').value.split(',').map(s=>s.trim()).filter(Boolean)};
 if(b.dataset.ap=='reject'&&!confirm('Отклонить '+u+'? При следующей попытке входа он снова появится в очереди.'))return;
 const r=await fetch('/admin/api/ad/pending/'+encodeURIComponent(u),{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));toast(r.ok?(b.dataset.ap=='reject'?'Отклонён':'Доступ разрешён'):(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));amLoad();users()});
$('#adAppr').onchange=async e=>{const on=e.target.checked;const r=await fetch('/admin/api/settings',{method:'POST',headers:H,body:JSON.stringify({ad_approval:on})});if(!r.ok){e.target.checked=!on;toast('Ошибка '+r.status);return}toast(on?'Вход по одобрению включён':'Вход по одобрению выключен')};
document.querySelector('.tabs.main button[data-tab=ad]').addEventListener('click',()=>amLoad());
// техник: массовая установка ПО на выбранные ПК (только из каталога)
$('#bulkSw').onclick=async()=>{const ids=[...SEL];if(!ids.length)return;let d;try{d=await api('/admin/api/pkgs')}catch(_){toast('Нет доступа к каталогу ПО');return}
 const ps=d.pkgs||[];if(!ps.length){toast('Каталог ПО пуст');return}
 const plats=new Set(ids.map(i=>devPlat((all.find(x=>x.id==i)||{}).os)));const mine=ps.filter(p=>plats.has(p.platform)),other=ps.filter(p=>!plats.has(p.platform));
 const li=p=>`<label><input type="checkbox" value="${p.id}"><span>${esc(p.name)}</span><span class="own" style="color:var(--mut)">${esc(PLAT[p.platform]||p.platform)}</span></label>`;
 $('#dpc').innerHTML=`<h3>ПО для выбранных компьютеров (${ids.length})</h3><p class="sub">Отметьте одну или несколько программ — на каждом ПК они встанут по очереди. Компьютеры с другой ОС для программы пропускаются.</p>
 <div class="seg" id="bsA" style="margin:0 0 10px"><button type="button" data-a="auto" class="on">Установить / обновить</button><button type="button" data-a="uninstall">Удалить</button></div>
 <input type="search" id="bsQ" placeholder="Поиск по каталогу"><div class="dl" id="bsL">${mine.map(li).join('')}${other.length?`<div class="mut" style="padding:6px 10px">Для других ОС</div>`+other.map(li).join(''):''}</div>
 <div class="row"><span class="mut" id="bsN" style="margin-right:auto;align-self:center">Выбрано: 0</span><button id="dpNo">Отмена</button><button class="p" id="bsGo" type="button" disabled>Далее</button></div>`;
 $('#dpm').classList.add('on');let act='auto';const sel=()=>[...document.querySelectorAll('#bsL input:checked')].map(x=>ps.find(p=>p.id==x.value)).filter(Boolean);
 $('#bsA').onclick=e=>{const b=e.target.closest('[data-a]');if(!b)return;act=b.dataset.a;$('#bsA').querySelectorAll('button').forEach(x=>x.classList.toggle('on',x===b))};
 $('#bsQ').oninput=()=>{const q=$('#bsQ').value.toLowerCase();document.querySelectorAll('#bsL label').forEach(l=>l.hidden=q&&!l.textContent.toLowerCase().includes(q))};
 $('#bsL').onchange=()=>{const n=sel().length;$('#bsN').textContent='Выбрано: '+n;$('#bsGo').disabled=!n};
 $('#bsGo').onclick=()=>{const list=sel();if(!list.length)return;if(list.length==1){openDeploy({pkg:list[0],action:act,devices:ids});return}bsConfirm(list,act,ids)}};
// несколько программ на выбранные ПК: одно подтверждение, задания по каждой программе (на ПК — по очереди)
function bsConfirm(list,act,ids){const un=act=='uninstall';
 const rows=list.map(p=>{const n=ids.filter(i=>devPlat((all.find(x=>x.id==i)||{}).os)==p.platform).length;return `<li>${esc(p.name)} <span class="mut">${esc(PLAT[p.platform]||p.platform)} · ${n?n+' ПК':'нет подходящих ПК'}</span></li>`}).join('');
 $('#dpc').innerHTML=`<h3>${un?'Удалить':'Установить / обновить'} ${list.length} программ на ${ids.length} ПК?</h3><p class="sub">${un?'<b style="color:var(--err)">Программы будут удалены.</b> ':''}Агент выполнит задания по очереди от имени SYSTEM / root; где программа уже стоит — обновит.</p><ul class="cl">${rows}</ul>
 <div class="row"><button id="dpNo">Отмена</button><button class="${un?'d':'p'}" id="bsRun" type="button">${un?'Удалить':'Подтвердить'}</button></div>`;
 $('#bsRun').onclick=async e=>{e.target.disabled=true;let q=0,sk=0,err=[];
  for(const p of list){const r=await fetch('/admin/api/jobs',{method:'POST',headers:H,body:JSON.stringify({package_id:p.id,action:act,devices:ids})});const d=await r.json().catch(()=>({}));
   if(!r.ok){err.push(p.name+': '+(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||r.status));if(r.status==403)break;continue}q+=d.queued||0;sk+=(d.skipped||[]).length}
  $('#dpm').classList.remove('on');toast('Поставлено заданий: '+q+(sk?' · пропущено (другая ОС): '+sk:'')+(err.length?' · ошибки: '+err.join('; '):''));if(!$('#tabSw').hidden)jobsLoad()}}
$('#bulkUpd').onclick=async()=>{const ids=[...SEL];if(!ids.length)return;
 const names=ids.map(i=>{const x=all.find(y=>y.id==i)||{};return '• '+(x.hostname||'—')+' — '+(x.version||'версия ?')}).slice(0,15).join('\n')+(ids.length>15?'\n… и ещё '+(ids.length-15):'');
 if(!confirm('Обновить RustDesk на '+ids.length+' ПК до версии сборки панели?\n\n'+names+'\n\nАгент заберёт команду в течение 5 минут; связь с ПК на время установки прервётся на ~1 мин. ПК, где версия уже последняя, пропускаются.'))return;
 const r=await fetch('/admin/api/devices/update',{method:'POST',headers:H,body:JSON.stringify({ids})});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||'Ошибка '+r.status);return}
 toast('Обновление до '+(d.latest||'последней версии')+': '+d.queued+' ПК'+(d.same?' · уже последняя: '+d.same:'')+(d.noagent&&d.noagent.length?' · агент давно не отвечал: '+d.noagent.slice(0,5).join(', '):''));load()};

// ---------------- API-токены
async function apitOpen(newTok){sideClose();let d;try{d=await api('/admin/api/api-tokens')}catch(_){toast('Ошибка');return}
 const e=esc,t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 const A=!!d.admin;const rows=d.tokens.map(k=>`<tr><td><code>${e(k.prefix)}…</code></td><td><input class="apn" data-id="${k.id}" value="${e(k.note||'')}" maxlength="200" placeholder="заметка" style="width:100%;min-width:150px"></td><td>${k.scope=='write'?'чтение и запись':k.scope=='write_bind'?'чтение и запись + привязка агентов':k.scope=='bind'?'чтение + привязка агентов':'только чтение'}${A&&(k.scope=='write'||k.scope=='write_bind')?`<br><label style="font-size:13px;white-space:nowrap" title="Задания ПО, каталог и плагины, обновление клиента, питание — по этому токену без кода 2FA"><input type="checkbox" class="ap2" data-id="${k.id}" ${k.no2fa?'checked':''}> без кода 2FA</label>`:''}</td>${A?`<td>${e(k.username)}</td>`:''}<td>${t(k.created_at)}</td><td>${k.expires_at?(k.expires_at<d.now?'<span style="color:var(--warn)">истёк</span> ':'')+t(k.expires_at):'бессрочно'}</td><td>${k.last_used?t(k.last_used)+'<br><span class="mut">'+e(k.last_ip||'')+'</span>':'<span class="mut">не использовался</span>'}</td><td><button class="apd" data-id="${k.id}" data-p="${e(k.prefix)}" title="Удалить токен" type="button">🗑</button></td></tr>`).join('')||'<tr><td colspan="8" class="mut">Токенов пока нет</td></tr>';
 $('#apitc').innerHTML=`<h3>API-токены</h3><p class="mut">Доступ к API панели для скриптов и интеграций: заголовок <code>Authorization: Bearer &lt;токен&gt;</code>, запросы к этой же админке (<code>/admin/api/…</code>). Токен действует от имени создавшего и с его правами${A?'':' (только ваши компьютеры и ваши права; токены перестают работать, если право «API-токены» снимут)'}. Действия, требующие подтверждения кодом 2FA (питание, задания ПО, пользователи, права, настройки), по токену недоступны.${A?' Галочка «без кода 2FA» открывает токену с правом записи работу с ПК: задания ПО, каталог и плагины, обновление клиента, питание. Пользователи, права, настройки, ключи, токены, копии и удаления остаются закрыты. Такой токен может запустить любую программу на всех ПК — храните его как пароль администратора и ставьте срок.':''} Токен показывается один раз — в базе хранится только его хэш.</p>
 ${newTok?`<div style="margin:10px 0;padding:10px;border:1px solid var(--line);border-radius:8px"><b>Новый токен — скопируйте сейчас, больше он не покажется:</b><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px"><code style="word-break:break-all">${e(newTok)}</code><button id="apiCp" type="button">Копировать</button></div></div>`:''}
 <div class="tw" style="overflow:auto"><table class="hwt" style="min-width:820px"><thead><tr><th>Токен</th><th>Заметка</th><th>Права</th>${A?'<th>Владелец</th>':''}<th>Создан</th><th>Действует до</th><th>Последнее использование</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
 <h4>Новый токен</h4><div class="adf" style="grid-template-columns:repeat(auto-fill,minmax(160px,1fr));display:grid;gap:8px;margin-top:10px"><label>Заметка<input type="text" id="apiNote" maxlength="200" placeholder="для чего токен"></label><label>Права<select id="apiScope" style="padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit"><option value="read">только чтение</option><option value="write">чтение и запись</option>${A?'<option value="bind">чтение + привязка агентов</option><option value="write_bind">чтение и запись + привязка агентов</option>':''}</select></label><label>Срок, дней (0 — бессрочно)<input id="apiDays" type="number" style="padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit" min="0" max="3650" value="90"></label></div>${A?'<p><label><input type="checkbox" id="apiNo2"> без кода 2FA: задания ПО, каталог и плагины, обновление клиента, питание (только для прав с записью)</label></p>':''}<p><button class="p" id="apiAdd" type="button">Создать токен</button></p>`;
 $('#apitm').classList.add('on');
 if(newTok)$('#apiCp').onclick=()=>{navigator.clipboard.writeText(newTok).then(()=>toast('Скопировано'),()=>toast('Не удалось скопировать — выделите токен вручную'))};
 document.querySelectorAll('#apitc .apn').forEach(i=>i.onchange=async()=>{try{await api('/admin/api/api-tokens/'+i.dataset.id+'/note',{method:'POST',headers:H,body:JSON.stringify({note:i.value})});toast('Заметка сохранена')}catch(_){toast('Ошибка')}});
 document.querySelectorAll('#apitc .apd').forEach(b=>b.onclick=async()=>{if(!confirm('Удалить токен '+b.dataset.p+'…? Скрипты с ним перестанут работать.'))return;try{await api('/admin/api/api-tokens/'+b.dataset.id,{method:'DELETE',headers:H})}catch(_){toast('Ошибка');return}toast('Токен удалён');apitOpen()});
 document.querySelectorAll('#apitc .ap2').forEach(b=>b.onchange=async()=>{const on=b.checked;if(on&&!confirm('Разрешить этому токену запускать задания на ПК, менять каталог и плагины, выключать ПК без кода 2FA?')){b.checked=false;return}try{await api('/admin/api/api-tokens/'+b.dataset.id+'/no2fa',{method:'POST',headers:H,body:JSON.stringify({on})});toast(on?'Токен работает без кода 2FA':'Для токена снова нужен код 2FA')}catch(_){b.checked=!on;toast('Не удалось изменить')}});
 $('#apiAdd').onclick=async()=>{let r;try{r=await api('/admin/api/api-tokens',{method:'POST',headers:H,body:JSON.stringify({note:$('#apiNote').value,scope:$('#apiScope').value,days:+$('#apiDays').value||0,no2fa:!!($('#apiNo2')&&$('#apiNo2').checked)})})}catch(_){toast('Не удалось создать токен');return}apitOpen(r.token)}}
$('#apitBtn').onclick=()=>apitOpen();$('#apitx').onclick=()=>{$('#apitm').classList.remove('on');$('#apitc').innerHTML=''};

// ---------------- шифрование копий и внешние хранилища rds-vault
async function vlOpen(){sideClose();let d,bn;try{[d,bn]=await Promise.all([api('/admin/api/vaults'),api('/admin/api/bnodes')])}catch(_){toast('Ошибка');return}const e=esc,t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 const rows=d.vaults.map(v=>{const s=v.status||{};const st=!s.checked?'<span class="mut">ещё не проверялось</span>':s.ok?`<span style="color:var(--ok)">● в сети</span> · копий ${s.count}, ${fmtSz(s.total||0)}, свободно ${fmtSz(s.free||0)} · последняя отправка ${t(s.last_ts)}`:`<span style="color:var(--err)">● ошибка</span>: ${e(s.error||'')}`;
  return `<tr><td>${e(v.name)}</td><td class="id" style="font-size:13px">${e(v.host)}:${v.port}</td><td style="font-size:13px">${st}</td><td><button class="d" data-vd="${v.id}">✕</button></td></tr>`}).join('')||'<tr><td colspan="4" class="mut">Хранилищ нет</td></tr>';
 $('#vlc').innerHTML=`<h3>Шифрование и внешние хранилища копий</h3>
 <h4>1. Шифрование</h4><p class="mut">${d.encrypted?'✅ Копии шифруются (age). Открытый ключ: <code style="font-size:11px;word-break:break-all">'+e(d.age_recipient)+'</code>':'⚠ Копии пока не шифруются, во внешние хранилища они не отправляются.'}</p>
 <p><button id="vlKey" ${d.encrypted?'':'class="p"'}>${d.encrypted?'Заменить ключ…':'Создать ключ шифрования'}</button></p><div id="vlKeyOut"></div>
 <h4>2. Хранилища</h4><p class="mut">Сервер RDS после каждой копии отправляет её (уже зашифрованной) во все хранилища по взаимному TLS. Хранилище умеет только принять файл и показать список — удалить копии по сети нельзя, старые оно чистит само.</p>
 <div class="tw"><table class="hwt"><thead><tr><th>Имя</th><th>Адрес</th><th>Состояние</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
 <div class="adf" style="grid-template-columns:repeat(auto-fill,minmax(160px,1fr));display:grid;gap:8px;margin-top:10px"><label>Имя<input type="text" id="vlN" placeholder="Сервер копий, диск 1 ТБ"></label><label>Адрес (IP или имя)<input type="text" id="vlH" placeholder="192.168.1.20"></label><label>Порт<input type="number" id="vlP" value="8743"></label><label>Каталог на той машине<input type="text" id="vlD" placeholder="/mnt/disk/rds-vault"></label><button class="p" id="vlAdd" type="button">Добавить</button></div><div id="vlOut"></div>
 <h4>3. Бэкап-ноды</h4><p class="mut">Нода ставится на любую машину (можно за NAT, без открытых портов): docker compose + токен отсюда. Она сама ходит к панели по адресу из токена каждые 15 минут и забирает новые зашифрованные копии (последние 5 лежат наготове), старые чистит сама.${bn.encrypted?'':' <b>Сначала создайте ключ шифрования (п. 1): незашифрованные копии нодам не отдаются.</b>'}</p>
 <div class="tw"><table class="hwt"><thead><tr><th>Имя</th><th>Адрес панели в токене</th><th>Состояние</th><th></th></tr></thead><tbody id="bnBody">${bnRows(bn)}</tbody></table></div>
 <div class="adf" style="grid-template-columns:repeat(auto-fill,minmax(200px,1fr));display:grid;gap:8px;margin-top:10px"><label>Имя<input type="text" id="bnN" placeholder="Бэкап в офисе, NAS"></label><label>Адрес панели для ноды<input type="text" id="bnU" value="${e(bn.default_url||'')}" title="Внешний (как видят ПК) или локальный адрес панели — как до неё достучится машина ноды"></label><button class="p" id="bnAdd" type="button">Добавить ноду</button></div><div id="bnOut"></div>`;
 $('#vlm').classList.add('on')}
function bnRows(bn){const e=esc,t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'—';
 return bn.nodes.map(n=>{const s=n.status||{},old=n.last_seen&&Date.now()/1000-n.last_seen>3*3600;
  const st=!n.last_seen?'<span class="mut">ещё не подключалась</span>':s.ok&&!old?`<span style="color:var(--ok)">● на связи</span> ${t(n.last_seen)} · копий ${s.count||0}, ${fmtSz(s.total||0)}, свободно ${fmtSz(s.free||0)} · свежая ${e(s.newest||'—')}`
   :`<span style="color:var(--err)">● ${old?'давно не было связи':'ошибка'}</span> ${t(n.last_seen)}${s.error?': '+e(s.error):''}`;
  return `<tr><td>${e(n.name)}</td><td class="id" style="font-size:13px">${e(n.url)}</td><td style="font-size:13px">${st}${n.last_ip?` <span class="mut">· ${e(n.last_ip)}</span>`:''}</td><td><button class="d" data-bnd="${n.id}" title="Отозвать токен ноды">✕</button></td></tr>`}).join('')||'<tr><td colspan="4" class="mut">Нод нет</td></tr>'}
$('#bkVault').onclick=vlOpen;$('#vlx').onclick=()=>$('#vlm').classList.remove('on');
$('#vlc').addEventListener('click',async e=>{const b=e.target;
 if(b.id=='vlKey'){if(b.textContent.startsWith('Заменить')&&!confirm('Заменить ключ? Новые копии будут шифроваться новым ключом; для старых копий нужен СТАРЫЙ закрытый ключ — не выбрасывайте его.'))return;
  const r=await fetch('/admin/api/backup-key',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
  const blob=URL.createObjectURL(new Blob(['# Закрытый ключ копий RDS ('+location.host+', '+new Date().toLocaleString('ru-RU')+')\n# Открытый: '+d.recipient+'\n'+d.secret+'\n'],{type:'text/plain'}));
  $('#vlKeyOut').innerHTML=`<div style="border:2px solid var(--warn);border-radius:10px;padding:10px;margin:6px 0"><b>Закрытый ключ показан ОДИН раз — сохраните его сейчас</b> (флешка, менеджер паролей). Без него копию не расшифровать; на сервере он не хранится.<pre style="white-space:pre-wrap;word-break:break-all;font-size:12px;margin:6px 0">${esc(d.secret)}</pre><a class="b p" href="${blob}" download="rds-backup-key.txt">⬇ Скачать файл ключа</a></div>`;toast('Ключ создан');return}
 if(b.id=='vlAdd'){const body={name:$('#vlN').value.trim(),host:$('#vlH').value.trim(),port:+$('#vlP').value,dir:$('#vlD').value.trim()||undefined};
  const r=await fetch('/admin/api/vaults',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
  $('#vlOut').innerHTML=`<div style="border:2px solid var(--warn);border-radius:10px;padding:10px;margin:8px 0"><b>Выполните на машине хранилища</b> (команда показана один раз: в ней закрытый ключ хранилища):<div class="cmdl"><code id="vlCmd">${esc(d.install)}</code><button type="button" id="vlCp">Копировать</button></div><p class="mut">${esc(d.note)}</p></div>`;
  $('#vlCp').onclick=()=>copy(d.install,'Команда скопирована');return}
 if(b.id=='bnAdd'){const r=await fetch('/admin/api/bnodes',{method:'POST',headers:H,body:JSON.stringify({name:$('#bnN').value.trim(),url:$('#bnU').value.trim()})});const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
  $('#bnOut').innerHTML=`<div style="border:2px solid var(--warn);border-radius:10px;padding:10px;margin:8px 0"><b>На машине ноды</b> (нужен Docker) — в пустой папке два файла и запуск. ${esc(d.note)}
   <p style="margin:8px 0 2px"><b>.env</b></p><div class="cmdl"><code>${esc(d.env.trim())}</code><button type="button" id="bnCpE">Копировать</button></div>
   <p style="margin:8px 0 2px"><b>compose.yaml</b></p><pre style="max-height:220px">${esc(d.compose)}</pre><button type="button" id="bnCpC">Копировать compose.yaml</button>
   <p style="margin:8px 0 2px"><b>Запуск</b></p><div class="cmdl"><code>docker compose up -d && docker logs -f rds-backup-node</code></div></div>`;
  $('#bnCpE').onclick=()=>copy(d.env.trim(),'.env скопирован');$('#bnCpC').onclick=()=>copy(d.compose,'compose.yaml скопирован');
  try{const bn=await api('/admin/api/bnodes');$('#bnBody').innerHTML=bnRows(bn)}catch(_){}return}
 if(b.dataset.bnd&&confirm('Отозвать ноду? Её токен перестанет работать; уже скачанные копии на ней останутся.')){const r=await fetch('/admin/api/bnodes/'+b.dataset.bnd,{method:'DELETE',headers:H});toast(r.ok?'Нода отозвана':'Ошибка '+r.status);vlOpen();return}
 if(b.dataset.vd&&confirm('Убрать хранилище из рассылки? Уже отправленные копии в нём останутся.')){const r=await fetch('/admin/api/vaults/'+b.dataset.vd,{method:'DELETE',headers:H});toast(r.ok?'Убрано':'Ошибка '+r.status);vlOpen()}});

// ---------------- 1.0.13: права в группах (админ панели — все группы и назначение админов групп; админ группы — свои группы)
let GP=null;
async function gpDraw(){try{GP=await api('/admin/api/gperms')}catch(_){toast('Ошибка');return false}const K=GP.perm_keys,e=esc,D=new Set(GP.danger);
 const dt=t=>t?new Date(t*1000).toISOString().slice(0,10):'';
 $('#gpb').innerHTML=GP.groups.map(g=>`<div class="gpg" data-g="${e(g.group)}"><h4 style="margin:14px 0 6px">${e(g.group)} <span class="mut" style="font-weight:400;font-size:12px">участников: ${g.members.length}</span></h4>`+
  (g.members.length?`<div class="tw"><table class="hwt gpt"><thead><tr><th>Пользователь</th>${GP.admin?'<th title="Админ группы назначает участникам шаблоны прав в этой группе">Админ группы</th>':''}<th>Шаблон в группе</th><th>До</th>${GP.admin?'<th>Отдельные права (исключения)</th>':''}<th>Действует в группе</th><th></th></tr></thead><tbody>`+
  g.members.map(m=>{const self=m.username==GP.me&&!GP.admin,has=new Set(m.perms);
   return `<tr data-u="${e(m.username)}"><td><b>${e(m.display_name||m.username)}</b><div class="mut">${e(m.username)}</div></td>${GP.admin?`<td style="text-align:center"><input type="checkbox" class="gpa"${m.gadmin?' checked':''}></td>`:''}
   <td><select class="gpr"${self?' disabled':''}><option value="">— нет —</option>${g.roles.map(r=>`<option value="${e(r.name)}"${r.name==m.role?' selected':''}${!r.ok&&r.name!=m.role?' disabled':''} title="${e(r.perms.map(k=>K[k]||k).join(', '))}">${e(r.title)}${r.ok?'':' — нельзя выдать'}</option>`).join('')}</select></td>
   <td><input type="date" class="gpu" value="${dt(m.until)}"${self?' disabled':''} title="Пусто — бессрочно"></td>
   ${GP.admin?`<td><div class="gpp">${g.ceiling.map(k=>`<label class="upi"><input type="checkbox" value="${e(k)}"${has.has(k)?' checked':''}><span>${D.has(k)?'⚠ ':''}${e(K[k]||k)}</span></label>`).join('')}</div></td>`:''}
   <td class="mut" style="font-size:12px">${m.effective.map(k=>e(K[k]||k)).join(', ')||'—'}${m.until&&m.until*1000<Date.now()?' <b>(срок истёк)</b>':''}</td>
   <td>${self?'':`<button class="p gps" type="button">Сохранить</button>`}</td></tr>`}).join('')+`</tbody></table></div>`:'<p class="mut">В группе нет пользователей</p>')+
  (GP.admin&&g.members.length?`<p><button class="gpas" type="button">Сохранить админов группы</button></p>`:'')+'</div>').join('')||'<p class="mut">Нет групп, где вы раздаёте права</p>';
 return true}
$('#gpBtn').onclick=async()=>{sideClose();if(await gpDraw())$('#gpm').classList.add('on')};
$('#gpx').onclick=()=>$('#gpm').classList.remove('on');
$('#gpb').addEventListener('click',async ev=>{const b=ev.target.closest('button');if(!b)return;const box=b.closest('.gpg'),g=box.dataset.g;
 if(b.classList.contains('gps')){const tr=b.closest('tr'),u=tr.dataset.u,body={role:tr.querySelector('.gpr').value,until:tr.querySelector('.gpu').value||'0'};
  if(GP.admin)body.perms=[...tr.querySelectorAll('.gpp input:checked')].map(x=>x.value);
  const r=await fetch('/admin/api/gperms/'+encodeURIComponent(g)+'/'+encodeURIComponent(u),{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));
  toast(r.ok?'Права в группе «'+g+'» сохранены':(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||'Ошибка '+r.status));if(r.ok)gpDraw();return}
 if(b.classList.contains('gpas')){const us=[...box.querySelectorAll('tr[data-u]')].filter(tr=>tr.querySelector('.gpa:checked')).map(tr=>tr.dataset.u);
  const r=await fetch('/admin/api/groups/'+encodeURIComponent(g)+'/gadmins',{method:'POST',headers:H,body:JSON.stringify({users:us})});const d=await r.json().catch(()=>({}));
  toast(r.ok?'Админы группы «'+g+'»: '+(d.users.join(', ')||'нет'):(typeof d.detail=='string'?d.detail:(d.detail&&d.detail.msg)||'Ошибка '+r.status));if(r.ok)gpDraw()}});
