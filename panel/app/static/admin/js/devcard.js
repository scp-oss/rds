// RDS-панель, админка: окна устройства: питание, ключи, железо, пароль, действия.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// обратный отсчёт до выключения/перезагрузки: команду ПК забирает раз в минуту, затем Windows ждёт 30 с, Linux/macOS — 1 мин
// задержка: у принятой команды — из ответа ПК («через N с»), иначе — из настроек меню ☰
const pwrDelay=(x,a)=>{const m=/через (\d+) с/.exec(x.cmd_result||'');if(m&&!x.cmd)return +m[1];const p=ME.power||{},v=p[(a||x.cmd)=='reboot'?'reboot_delay':'shutdown_delay'];return v==null?60:+v};
const hSec=s=>{s=+s||0;return s<=0?'сразу':s<60?s+' с':Math.floor(s/60)+' мин'+(s%60?' '+s%60+' с':'')};
function cdChip(lbl,dl,approx,tip){return `<span class="chip w cd" data-dl="${dl}" data-lbl="${lbl}${approx?' ≈':''}" data-done="${lbl==='выключение'?'выключается…':'перезагружается…'}" title="${tip}">${lbl}…</span>`}
function pwCell(x){if(x.source=='hbbs')return '';const id=esc(x.id);
 if(x.cmd=='shutdown'||x.cmd=='reboot'){const lbl=x.cmd=='shutdown'?'выключение':'перезагрузка';
  return `<span class="pw">${cdChip(lbl,(+x.cmd_at||now)+60+pwrDelay(x),true,'Примерно: ПК заберёт команду в течение минуты, затем '+hSec(pwrDelay(x))+' до '+(x.cmd=='shutdown'?'выключения':'перезагрузки'))}<button data-c="updc" data-id="${id}" title="Отменить">✕</button></span>`}
 const ack=/^(выключается|перезагружается)/.exec(x.cmd_result||'');
 if(ack&&!x.cmd){const dl=(+x.cmd_at||0)+pwrDelay(x);if(now<dl+60)return `<span class="pw">${cdChip(ack[1]=='выключается'?'выключение':'перезагрузка',dl,false,'ПК принял команду и показал пользователю предупреждение')}</span>`}
 if(x.online)return `<span class="pw"><button class="off" data-c="pwr" data-a="shutdown" data-id="${id}" title="Выключить">⏻</button><button class="rb" data-c="pwr" data-a="reboot" data-id="${id}" title="Перезагрузить">⟳</button></span>`;
 if(IPM!='l')return '<span class="mut" title="Включение (Wake-on-LAN) — в режиме «Локальный IP»">—</span>';
 return x.mac?`<span class="pw"><button class="on" data-c="wake" data-id="${id}" title="Включить (Wake-on-LAN, MAC ${esc(x.mac)}). Только ПК в локальной сети сервера с разрешённым пробуждением по сети">⏻</button></span>`
  :'<span class="pw"><button disabled title="MAC-адрес неизвестен — выполните на ПК команду обновления данных (Hardware)" style="opacity:.4;cursor:not-allowed">⏻</button></span>'}
function askPower(x,a){const e=esc,w=a=='shutdown'?'Выключить':'Перезагрузить';
 $('#hwc').innerHTML=`<h3>${w} ${e(x.hostname||x.id)}?</h3><p class="sub">ID ${e(x.id)}</p>
 <p class="mut">ПК получит команду в течение минуты и ${a=='shutdown'?'выключится':'перезагрузится'} ${pwrDelay({},a)>0?'через '+hSec(pwrDelay({},a)):'сразу'}; пользователь увидит предупреждение (текст — в меню ☰). Несохранённые данные на ПК будут потеряны.${x.agent_ok?'':'<br><b style="color:var(--warn)">Агент на этом ПК давно не отвечал</b> — выполните на ПК команду обновления данных (окно Hardware) от администратора.'}</p>
 <div class="row"><button id="pwNo">Отмена</button><button class="${a=='shutdown'?'d':'p'}" id="pwGo" data-id="${e(x.id)}" data-a="${a}">${w}</button></div>`;$('#hwm').classList.add('on')}
const CAN=k=>ADM||!!(ME&&ME.perms&&ME.perms[k]);const SELOK=()=>ADM||CAN('deploy')||CAN('delete')||PLUG.some(p=>p.actions.length);
function swCell(x){if(x.source=='hbbs')return '<span class="mut">—</span>';
 if(x.pending&&!x.cmd)return '<span class="chip w" title="Карантин: пользователи групп не видят этот ПК, пока администратор его не примет">ждёт принятия</span>'+(ADM?`<button class="p" data-c="qacc" data-id="${esc(x.id)}" title="Принять ПК">✓ Принять</button><button class="d" data-c="qrej" data-id="${esc(x.id)}" title="Отклонить: убрать из групп и удалить клиент с ПК">✕</button>`:'');
 if(x.removed_at)return `<span class="chip w" title="Клиент удалён командой из панели ${esc(new Date(x.removed_at*1000).toLocaleString('ru-RU'))}">клиент удалён</span>`;
 if(x.cmd=='remove')return '<span class="chip w" title="ПК заберёт команду, когда выйдет на связь">ждёт удаления клиента</span>'+(ADM?`<button data-c="updc" data-id="${esc(x.id)}" title="Отменить">✕</button>`:'');
 if(x.cmd=='removing')return '<span class="chip w">клиент удаляется…</span>';
 let h=`<span class="v"><abbr title="RustDesk Client" style="text-decoration:none;cursor:help">RDC</abbr> ${esc(x.version||'?')}</span>`;
 if(x.cmd=='update')h+=` <span class="chip" title="ПК заберёт задание в течение 5 минут">ждёт обновления</span>`+(CAN('update')?`<button data-c="updc" data-id="${esc(x.id)}" title="Отменить">✕</button>`:'');
 else if(x.cmd=='running')h+=' <span class="chip w">обновляется…</span>';
 else if(CAN('update')&&LATEST&&x.version&&vlt(x.version,LATEST))h+=`<button class="upd" data-c="upd" data-id="${esc(x.id)}" title="Доступна версия ${esc(LATEST)}">⬆ ${esc(LATEST)}</button>`;
 if(CAN('hw'))h+=`<button data-c="sw" data-id="${esc(x.id)}" title="Установленные программы">ПО${x.sw_count?' ('+x.sw_count+')':''}</button>`;
 if(x.cmd_result&&!/^(выключается|перезагружается)/.test(x.cmd_result))h+=`<div class="r">${esc(x.cmd_result)}${x.cmd_at?' · '+new Date(x.cmd_at*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):''}</div>`;
 return h}
async function openSw(id){const d=await api('/admin/api/devices/'+encodeURIComponent(id)+'/software');const e=esc,t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'';
 let SD=0;const fd=s=>s?s.slice(8,10)+'.'+s.slice(5,7)+'.'+s.slice(0,4):'';   // 1.0.13: дата установки; щелчок по заголовку — сначала новые / старые / по названию
 const rows=q=>{let l=(d.software||[]).filter(a=>!q||(a.n+' '+a.p).toLowerCase().includes(q));if(SD)l=[...l].sort((x,y)=>(x.d||'')==(y.d||'')?0:!x.d?1:!y.d?-1:(x.d<y.d?SD:-SD));return l.map(a=>`<tr><td>${e(a.n)}</td><td class="id" style="font-size:12px;font-weight:500">${e(a.v)}</td><td class="mut">${e(a.p||'')}</td><td class="mut" style="white-space:nowrap">${fd(a.d||'')}</td><td>${(()=>{const pi=typeof plugInv=='function'?plugInv(a.n):null;return pi?`<span class="chip" title="Удаление — действием плагина «${e(pi.p.title)}»">плагин</span> <button class="swdel" data-plug="${e(pi.p.id)}/${e(pi.a.id)}" data-id="${e(d.id)}" title="${e(pi.p.title)}: ${e(pi.a.title)}">Удалить</button>`:ADM?`<button class="swdel" data-swdel="${e(a.n)}" data-id="${e(d.id)}" title="Удалить программу с этого ПК">Удалить</button>`:''})()}</td></tr>`).join('')};
 $('#hwc').innerHTML=`<h3>Установленное ПО — ${e(d.hostname||d.id)}</h3><p class="sub">${d.sw_at?(d.software||[]).length+' программ · данные от '+t(d.sw_at):'данных нет — выполните на ПК команду обновления данных (окно Hardware)'}</p>
 <input type="search" id="swQ" placeholder="Поиск по названию или издателю" style="width:100%">
 <div class="swl"><table class="hwt"><thead><tr><th>Программа</th><th>Версия</th><th>Издатель</th><th id="swDh" style="cursor:pointer;white-space:nowrap" title="Щелчок — сортировка по дате установки">Установлено <span id="swDa"></span></th><th></th></tr></thead><tbody id="swB">${rows('')}</tbody></table></div>`;
 $('#swQ').oninput=()=>{$('#swB').innerHTML=rows($('#swQ').value.trim().toLowerCase())};
 $('#swDh').onclick=()=>{SD=SD==0?1:SD==1?-1:0;$('#swDa').textContent=SD==1?'↓':SD==-1?'↑':'';$('#swQ').oninput()};$('#hwm').classList.add('on')}
function askUpd(x){const e=esc;
 $('#hwc').innerHTML=`<h3>Обновить RustDesk</h3><p class="sub">${e(x.hostname||x.id)} · ID ${e(x.id)}</p>
 <p>Версия <b>${e(x.version||'?')}</b> → <b>${e(LATEST)}</b>.</p>
 <p class="mut">ПК заберёт задание в течение 5 минут. На время обновления (1–2 мин) RustDesk на нём перезапустится — открытый сеанс прервётся. Настройки, пароль и регистрация сохраняются.${x.agent_ok?'':'<br><b style="color:var(--warn)">Агент на этом ПК давно не отвечал</b> — на старых установках сначала выполните команду обновления данных (окно Hardware) от администратора.'}</p>
 <div class="row"><button id="updNo">Отмена</button><button class="p" id="updGo" data-id="${e(x.id)}">Обновить</button></div>`;$('#hwm').classList.add('on')}
function hwRow(k,v){return `<dt>${k}</dt><dd>${v||'<span class="mut">—</span>'}</dd>`}
// ключ: по умолчанию скрыт (видны последние 5 символов), «глазик» показывает целиком; коды продукта (plain) — открыто
function keyVal(v,full,plain){if(!v)return '';const cp=full&&!/•/.test(v)?` <button type="button" class="kcp" data-kcopy="${esc(v)}" title="Скопировать">⧉</button>`:'';
 if(plain||/•/.test(v))return `<code class="pk">${esc(v)}</code>${cp}`;const m='•••••-•••••-•••••-•••••-'+v.slice(-5);
 return `<code class="pk" data-k="${esc(v)}" data-m="${m}">${m}</code> <button type="button" class="keye" title="Показать ключ" aria-label="Показать ключ">👁</button>${cp}`}
document.addEventListener('click',e=>{const b=e.target.closest('.keye');if(!b)return;const c=b.previousElementSibling;if(!c||!c.dataset.k)return;
 const show=c.textContent==c.dataset.m;c.textContent=show?c.dataset.k:c.dataset.m;b.textContent=show?'🙈':'👁';b.title=show?'Скрыть ключ':'Показать ключ'});
const GVLK='<span class="chip" title="Общедоступный ключ KMS-клиента этой редакции (GVLK) — Microsoft публикует его открыто; сама активация идёт через KMS-сервер">GVLK</span>';
function keyRows(d,w){const k=d.keys||{};if(w=='win')return (k.win_key||k.win_pid?hwRow('Ключ Windows',keyVal(k.win_key,k.full))+(k.win_bios&&k.win_bios!=k.win_key?hwRow('Ключ в BIOS',keyVal(k.win_bios,k.full)):'')+hwRow('Код продукта',keyVal(k.win_pid,true,true)):'');
 const more=(k.off_more||[]).map(m=>{const t=/Office\d\d([A-Za-z]+?)(20\d\d)?(VL|R|_)/.exec(m.name||''),nm=t?(t[1].replace(/([a-z])([A-Z])/g,'$1 $2')+(t[2]?' '+t[2]:'')):(m.name||'Office');
  return hwRow(esc(nm),(m.key?'Ключ '+keyVal(m.key,k.full)+(m.gvlk?' '+GVLK:''):'')+(m.pid?`<div>Код продукта ${keyVal(m.pid,true,true)}</div>`:'')+(m.status&&m.status!='1'?' <span class="chip w">не активирован</span>':''))}).join('');
 return d.office&&(k.off_key||k.off_pid||more)?(k.off_key?hwRow('Ключ Office',keyVal(k.off_key,k.full)+(k.off_gvlk?' '+GVLK:'')):'')+(k.off_pid?hwRow('Код продукта Office',keyVal(k.off_pid,true,true)):'')+more:''}
document.addEventListener('click',e=>{const b=e.target.closest('[data-kcopy]');if(b)copy(b.dataset.kcopy,'Скопировано')});
async function openHw(id){const d=await api('/admin/api/devices/'+encodeURIComponent(id)+'/hw');const e=esc,t=x=>x?new Date(x*1000).toLocaleString('ru-RU'):'';
 const PST={ok:['var(--ok)','Подключён'],offline_mode:['var(--warn)','Автономный режим («Работать автономно»)'],disconnected:['var(--err)','Был подключён, сейчас не подключён']};
 const pdot=p=>{const v=PST[p.state]||['var(--off)','Статус неизвестен — обновится при следующем сборе данных'];return `<span class="dot" style="background:${v[0]};margin:0 8px 0 0" title="${v[1]}"></span>`};
 const pr=(d.printers||[]).map(p=>`<tr><td title="${e((PST[p.state]||[,'Статус неизвестен'])[1])}">${pdot(p)}${e(p.name)}${p.default?' <span class="chip">по умолчанию</span>':''}</td><td>${p.type=='usb'?'USB':p.type=='network'?'сеть':'другое'}</td><td class="id" style="font-size:12px">${e(p.ip)||'—'}</td><td class="id" style="font-size:12px">${e(p.mac)||'—'}</td></tr>`).join('');
 const SST={ok:['var(--ok)','Подключён'],problem:['var(--warn)','Есть, но не работает: отключён в диспетчере устройств или ошибка драйвера'],disconnected:['var(--err)','Был подключён, сейчас не подключён']};
 const sdot=p=>{const v=SST[p.state]||['var(--off)','Статус неизвестен — обновится при следующем сборе данных'];return `<span class="dot" style="background:${v[0]};margin:0 8px 0 0" title="${v[1]}"></span>`};
 const sc=(d.scanners||[]).map(p=>`<tr><td title="${e((SST[p.state]||[,'Статус неизвестен'])[1])}">${sdot(p)}${e(p.name)}</td><td>${p.type=='usb'?'USB':p.type=='network'?'сеть':'другое'}</td><td class="id" style="font-size:12px">${e(p.ip)||'—'}</td><td class="id" style="font-size:12px">${e(p.mac)||'—'}</td></tr>`).join('');
 const LST=['Принтеры','Сканеры','Антивирус'];
 const hi=(d.history||[]).map(h=>`<tr><td style="white-space:nowrap">${t(h.ts)}</td><td>${e(h.field)}</td><td>${LST.includes(h.field)
  ?(h.old&&h.old!='—'?`<div style="color:var(--err)">− ${e(h.old)}</div>`:'')+(h.new&&h.new!='—'?`<div style="color:var(--ok)">+ ${e(h.new)}</div>`:'')
  :`<s class="mut">${e(h.old)}</s><br>${e(h.new)}`}</td></tr>`).join('');
 $('#hwc').innerHTML=`<h3>Hardware — ${e(d.hostname||d.id)}</h3><p class="sub">ID ${e(d.id)} · ${d.hw_at?'данные от '+t(d.hw_at):(d.from_rustdesk?'только то, что прислал RustDesk — запустите команду ниже':'данных нет')}</p>
 <dl class="hwg">${hwRow('ОС',e(fmtOS(d.os)))}${d.added_at||d.added_by?hwRow('Добавлен',(d.added_by?`<b>${e(d.added_name||d.added_by)}</b>${d.added_name&&d.added_name!=d.added_by?' <span class="mut">('+e(d.added_by)+')</span>':''} · `:'')+(d.added_at?(()=>{const x=new Date(d.added_at*1000);return ['Вс','Пн','Вт','Ср','Чт','Пт','Сб'][x.getDay()]+', '+x.toLocaleDateString('ru-RU')+' <span class="mut">'+x.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})+'</span>'})():'')+(d.added_how?' <span class="mut">· '+e(d.added_how)+(d.invited_by&&d.invited_via?' ('+e(d.invited_via)+')':'')+'</span>':'')):''}${d.activation||/windows/i.test(d.os)?hwRow('Активация',d.activation?`<span style="color:${/^Активирована/.test(d.activation)?'var(--ok)':'var(--warn)'}">${e(d.activation)}</span>`:''):''}${keyRows(d,'win')}${d.office?hwRow('MS Office',`<span title="${e(d.office_detail||'')}" style="color:${/· Активирован|Подписка/.test(d.office)&&!/Не активирован|Льготный/.test(d.office)?'var(--ok)':'var(--warn)'}">${e(d.office)}</span>`):''}${keyRows(d,'off')}${hwRow('Антивирус',(d.antivirus||[]).map(a=>`<div>${e(a.name)} — <b style="color:${a.enabled?'var(--ok)':'var(--err)'}">${a.enabled?'вкл':'выкл'}</b>${a.uptodate===false?' <span style="color:var(--warn)">· базы устарели</span>':a.uptodate===true?' <span class="mut">· базы актуальны</span>':''}</div>`).join('')||(d.hw_at?'<span style="color:var(--warn)">не найден</span>':''))}${hwRow('Процессор',e(d.cpu))}${d.board?hwRow('Мат. плата',e(d.board)):''}${hwRow('Видеокарта',e(d.gpu))}${hwRow('Память',e(d.ram)+(d.ram_slots?` · <span title="Установлено планок из слотов на материнской плате">планок ${e(d.ram_used||'0')} из ${e(d.ram_slots)}</span>${d.ram_mods?' ('+e(d.ram_mods)+')':''}`:''))}${hwRow('Системный диск',e(d.disk))}${hwRow('Сеть',e(d.nic))}${d.bt||plugActs('bt',d.id)?hwRow('Bluetooth',`<span style="color:${/включён/.test(d.bt)?'var(--ok)':/отключён|ошибка/.test(d.bt)?'var(--warn)':'var(--mut)'}">${e(d.bt||'нет данных')}</span>${plugActs('bt',d.id)}`):''}
 ${hwRow('MAC',`<span id="hwMacV" style="display:inline-flex;gap:8px;align-items:center"><span class="id" style="font-size:13px;font-weight:500">${e(d.mac)||'<span class="mut">—</span>'}</span><button id="hwMacE" title="Изменить MAC" style="border:0;background:none;padding:0 2px;cursor:pointer;color:var(--mut);font-size:14px">✏️</button></span>
 <span id="hwMacF" hidden style="display:none;gap:6px;align-items:center"><input id="hwMac" value="${e(d.mac)}" placeholder="aa:bb:cc:dd:ee:ff" style="font:13px ui-monospace,Consolas,monospace;padding:4px 6px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);width:170px"><button id="hwMacS" data-id="${e(d.id)}">Сохранить</button><button id="hwMacC">Отмена</button></span>`)}
 ${d.agent_host||d.rd_host?hwRow('Адрес панели',[['агент',d.agent_host],['RustDesk',d.rd_host]].filter(a=>a[1]).map(a=>a[0]+': '+e(a[1])+(a[1]!=d.api_host?' <span class="chip w" title="Текущий адрес — '+e(d.api_host)+'. Агент перейдёт сам (до суток), RustDesk — после этого">старый адрес</span>':'')).join(' · ')):''}${hwRow('Локальный IP',e(d.local_ip))}${hwRow('Внешний IP',e(d.ext_ip))}${d.isp?hwRow('Провайдер',e(d.isp)+' <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" class="mut" style="font-size:11px">DB-IP</a>'):''}${hwRow('Пользователи',e(d.users))}${hwRow('Сейчас вошёл',e(d.logged_user))}</dl>
 <h4>Принтеры</h4>${pr?`<table class="hwt"><thead><tr><th>Принтер</th><th>Подключение</th><th>IP</th><th>MAC</th></tr></thead><tbody>${pr}</tbody></table>`:'<p class="mut">Нет данных или принтеров нет</p>'}
 <h4>Сканеры</h4>${sc?`<table class="hwt"><thead><tr><th>Сканер</th><th>Подключение</th><th>IP</th><th>MAC</th></tr></thead><tbody>${sc}</tbody></table>`:'<p class="mut">Нет данных или сканеров нет</p>'}
 <h4>История изменений</h4>${hi?`<table class="hwt"><tbody>${hi}</tbody></table>`:'<p class="mut">Изменений не было</p>'}
 <h4>Агент на ПК</h4><p style="margin:0 0 8px">${d.agent_bound?'<span class="chip">🔒 привязан своим ключом</span>':d.agent_revoked&&!d.agent_bind_open?'<span class="chip w" title="Агент этого ПК отклоняется панелью, пока не разрешена новая привязка">⛔ привязка отозвана</span>':d.agent_bind_open?'<span class="chip w">ждёт привязки (окно открыто)</span>':'<span class="chip w">не привязан — работает по общему токену</span>'} ${ADM?'':'<!--'}${d.agent_bound?`<button id="hwAkReset" data-id="${e(d.id)}" title="После переустановки системы или замены ПК: следующий запрос агента в течение часа получит новый ключ">Разрешить новую привязку</button> <button id="hwAkRevoke" class="d" data-id="${e(d.id)}" title="Удалить ключ агента и не принимать этот агент, пока не будет разрешена привязка (ПК украден, списан, подозрительная активность)">Отозвать привязку</button>`:`<button id="hwAkBind" data-id="${e(d.id)}" title="Строгий режим отклоняет агент этого ПК: первый запрос агента в течение 15 минут получит свой ключ">Разрешить привязку</button>`}${ADM?'':'-->'}</p>
 ${ADM?`<h4>Удалить клиент с ПК</h4><p style="margin:0 0 8px">${d.removed_at?`<span class="chip w">клиент удалён ${e(new Date(d.removed_at*1000).toLocaleString('ru-RU'))}</span> <span class="mut">— запись осталась для истории; удалить её можно кнопкой удаления ПК</span>`
  :d.cmd=='remove'?`<span class="chip w">ждёт удаления — ПК заберёт команду, когда выйдет на связь</span> <button id="hwRmC" data-id="${e(d.id)}">Отменить</button>`
  :d.cmd=='removing'?'<span class="chip w">удаляется…</span>'
  :`<button class="d" id="hwRm" data-id="${e(d.id)}">🗑 Удалить клиент</button> <span class="mut">— при следующей связи ПК удалит RustDesk, его настройки и задания агента; запись здесь останется с пометкой</span>`}</p>`:''}
 <h4>Обновить данные без переустановки RustDesk</h4><p style="margin:0 0 8px"><button class="p" id="hwRefresh" ${CAN('refresh')?'':'hidden'} data-id="${e(d.id)}" title="Агент на ПК соберёт данные заново в течение минуты">⟳ Обновить данные сейчас</button> <span class="mut">— через агента, без команды на ПК (агент уже установлен)</span></p><p class="mut" style="margin:0 0 4px">Выполнить на этом ПК один раз (от администратора) — заодно включится автообновление при загрузке и каждые 12 ч:</p>
 <div class="cmdl"><span class="mut" style="width:62px">Windows</span><code>${e(d.cmd_win)}</code><button data-cp="${e(d.cmd_win)}">⧉</button></div>
 <div class="cmdl"><span class="mut" style="width:62px">Linux/Mac</span><code>${e(d.cmd_unix)}</code><button data-cp="${e(d.cmd_unix)}">⧉</button></div>`;
 $('#hwm').classList.add('on')}
$('#hwx').onclick=()=>$('#hwm').classList.remove('on');
// 1.0.18: карантин — принять / отклонить из строки ПК
$('#tb').addEventListener('click',async e=>{const b=e.target.closest('button[data-c="qacc"],button[data-c="qrej"]');if(!b)return;e.stopPropagation();const id=b.dataset.id,x=all.find(y=>y.id==id)||{},nm=x.hostname||id;
 if(b.dataset.c=='qrej'&&!confirm('Отклонить ПК '+nm+'?\n\nОн будет убран из групп, а при следующей связи с него удалится клиент RustDesk и агент.'))return;
 const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+(b.dataset.c=='qacc'?'/accept':'/reject'),{method:'POST',headers:H});const d=await r.json().catch(()=>({}));
 toast(r.ok?(b.dataset.c=='qacc'?'ПК принят: '+nm:'ПК отклонён: клиент будет удалён'):(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));load()},true);
// 1.0.17: удалить клиент с ПК / отменить, пока ПК не забрал команду
$('#hwm').addEventListener('click',async e=>{const t=e.target;if(t.id!='hwRm'&&t.id!='hwRmC')return;const id=t.dataset.id,x=all.find(y=>y.id==id)||{},nm=x.hostname||id;
 if(t.id=='hwRm'){if(!confirm('Удалить клиент с ПК '+nm+'?\n\nПри следующей связи (раз в минуту, если ПК включён) с него удалятся RustDesk, его настройки и задания агента. Подключиться к нему больше не получится, пока клиент не установят заново. Запись в панели останется с пометкой «клиент удалён».'))return;
  const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/remove-client',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));
  toast(r.ok?(d.note?'Команда поставлена. '+d.note:'Команда поставлена — ПК удалит клиент в течение минуты'):(typeof d.detail=='string'?d.detail:'Ошибка '+r.status))}
 else{const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/update/cancel',{method:'POST',headers:H});toast(r.ok?'Удаление отменено':'Ошибка '+r.status)}
 await load();if(typeof openHw=='function')openHw(id)});
$('#hwm').addEventListener('click',async e=>{if((e.target.id=='hwm'&&DOWN==e.target)){$('#hwm').classList.remove('on');return}
 if(e.target.id=='updNo'||e.target.id=='pwNo'){$('#hwm').classList.remove('on');return}
 if(e.target.id=='pwGo'){const a=e.target.dataset.a,r=await fetch('/admin/api/devices/'+encodeURIComponent(e.target.dataset.id)+'/power',{method:'POST',headers:H,body:JSON.stringify({action:a})});const d=await r.json().catch(()=>({}));
  $('#hwm').classList.remove('on');toast(r.ok?((a=='shutdown'?'Выключение':'Перезагрузка')+' — ПК выполнит в течение минуты'+(d.note?'. '+d.note:'')):('Ошибка '+r.status));load();return}
 if(e.target.id=='updGo'){const r=await fetch('/admin/api/devices/'+encodeURIComponent(e.target.dataset.id)+'/update',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));
  $('#hwm').classList.remove('on');toast(r.ok?(d.note?'Задание поставлено. '+d.note:'Задание поставлено — ПК обновится в течение 5 минут'):('Ошибка '+r.status));load();return}
 const c=e.target.closest('button[data-cp]');if(c){copy(c.dataset.cp,'Команда скопирована');return}
 if(e.target.id=='hwMacE'){$('#hwMacV').style.display='none';const f=$('#hwMacF');f.hidden=false;f.style.display='inline-flex';$('#hwMac').focus();$('#hwMac').select();return}
 if(e.target.id=='hwMacC'){$('#hwMacF').style.display='none';$('#hwMacV').style.display='inline-flex';return}
 if(e.target.id=='hwMacS'){const r=await fetch('/admin/api/devices/'+encodeURIComponent(e.target.dataset.id)+'/net',{method:'POST',headers:H,body:JSON.stringify({mac:$('#hwMac').value.trim()})});
  const d=await r.json().catch(()=>({}));toast(r.ok?'MAC сохранён':(d.detail||'Ошибка '+r.status));if(r.ok){load();openHw(e.target.dataset.id)}}});
function stepsHtml(a){return (a||[]).map(l=>{const c=/^✓/.test(l)?'var(--ok)':(/^✗/.test(l)||/ЗАПРЕЩ/.test(l))?'var(--err)':/^!/.test(l)?'var(--warn)':'var(--fg)';return `<div style="color:${c}">${esc(l)}</div>`}).join('')}
let ADS={};
async function adStatus(fresh){try{ADS=await api('/admin/api/ad/status'+(fresh?'?fresh=1':''))}catch(_){return}const b=$('#adBtn');
 if(ADS.joined){b.innerHTML=`<span class="d ${ADS.ok===true?'ok':ADS.ok===false?'bad':''}"></span>${esc(ADS.kind_name||'AD')}: ${esc(ADS.domain)}`;b.title=ADS.ok===false?'Контроллер домена не отвечает: '+ADS.error:'Панель в домене '+ADS.domain+' — вход учётками AD'}
 else{b.textContent='Ввести в домен';b.title='Включить вход в панель и RustDesk учётками домена (Windows AD или FreeIPA)'}}
function adModal(){const e=esc;
 if(ADS.joined){$('#admc').innerHTML=`<h3>Домен ${e(ADS.domain)} <span class="chip">${e(ADS.kind_name||'AD')}</span></h3><p class="sub">${ADS.ok===true?'✓ контроллер отвечает':ADS.ok===false?'✗ контроллер не отвечает: '+e(ADS.error):'проверка…'}</p>
  <dl class="hwg">${hwRow('Контроллер',e(ADS.url))}${hwRow('Учётка панели',e(ADS.bind_user))}${hwRow('Администраторы',e(ADS.admin_group))}${hwRow('Группы',`«${e(ADS.group_prefix)}Имя» → группа «Имя»`)}${hwRow('Пользователей из AD',String(ADS.users))}</dl>
  <div class="row"><button id="adChk">Проверить</button><button id="adSet">Настройки</button><button class="d" id="adLeave">Вывести из домена</button></div>`}
 else{$('#admc').innerHTML=`<h3>Ввести в домен</h3><p class="sub">Пользователи домена смогут входить в RustDesk и (администраторы) в эту панель. Пускаются только участники групп с префиксом: в Windows AD «RDS Office» → группа «Office», во FreeIPA «rds-office» → «office».</p>
  <form class="adf" id="adjf" autocomplete="off">
  <span class="seg" id="adjK"><button type="button" data-k="ad" class="on">Windows AD</button><button type="button" data-k="freeipa">FreeIPA</button></span>
  <label>Домен<input type="text" id="adjD" placeholder="corp.example.local" required></label>
  <label>Контроллер домена (необязательно)<input type="text" id="adjS" placeholder="dc01.corp.example.local или 192.168.0.10 — пусто: найти по имени домена"></label>
  <label>Учётка домена для поиска пользователей<input type="text" id="adjU" placeholder="svc-rds или svc-rds@corp.example.local"></label>
  <label>Пароль<input type="password" id="adjP" autocomplete="new-password"></label>
  <label>Группа администраторов панели<input type="text" id="adjG" value="RDS Admins"></label>
  <label class="ck" id="adjCl"><input type="checkbox" id="adjC" checked> Создать эту группу в AD, если её нет (нужны права на создание групп)</label>
  <div class="row"><button type="button" id="adjX">Отмена</button><button class="p" id="adjGo">Ввести в домен</button></div></form>
  <pre id="adjOut" style="white-space:pre-wrap;margin:10px 0 0"></pre>
  <p class="mut" style="margin-top:8px">Пароль учётки хранится в базе панели. Лучше отдельная учётка без прав администратора (обычный пользователь домена может искать в каталоге).</p>`}
 $('#adm').classList.add('on')}
$('#adBtn').onclick=async()=>{await adStatus(1);adModal()};
$('#admx').onclick=()=>$('#adm').classList.remove('on');
$('#adm').addEventListener('click',async ev=>{const t=ev.target;
 if((t.id=='adm'&&DOWN==t&&!document.getElementById('adjf'))||t.id=='adjX'){$('#adm').classList.remove('on');return}
 const kb=t.closest('#adjK button');if(kb){document.querySelectorAll('#adjK button').forEach(x=>x.classList.toggle('on',x==kb));const ipa=kb.dataset.k=='freeipa';
  $('#adjG').value=ipa?'rds-admins':'RDS Admins';$('#adjCl').style.display=ipa?'none':'';$('#adjU').placeholder=ipa?'svc-rds (обычный пользователь FreeIPA)':'svc-rds или svc-rds@corp.example.local';return}
 if(t.id=='adChk'){await adStatus(1);adModal();toast(ADS.ok?'Контроллер отвечает':'Контроллер не отвечает');return}
 if(t.id=='adSet'){$('#adm').classList.remove('on');document.querySelector('.tabs.main button[data-tab=ad]').click();return}
 if(t.id=='adLeave'){if(!confirm('Вывести панель из домена '+ADS.domain+'? Вход учётками AD перестанет работать; локальные учётки продолжат работать.'))return;
  await api('/admin/api/ad/leave',{method:'POST',headers:H});await adStatus();$('#adm').classList.remove('on');toast('Вход через AD выключен');return}});
$('#adm').addEventListener('submit',async ev=>{if(ev.target.id!='adjf')return;ev.preventDefault();$('#adjOut').textContent='Подключаюсь…';$('#adjGo').disabled=true;
 try{const r=await fetch('/admin/api/ad/join',{method:'POST',headers:H,body:JSON.stringify({kind:document.querySelector('#adjK .on')?.dataset.k||'ad',domain:$('#adjD').value.trim(),server:$('#adjS').value.trim(),user:$('#adjU').value.trim(),password:$('#adjP').value,admin_group:$('#adjG').value.trim(),create_groups:$('#adjC').checked})});
  const d=await r.json().catch(()=>({}));$('#adjOut').innerHTML=stepsHtml(r.ok?d.steps:['✗ '+(d.detail||'Ошибка '+r.status)]);if(r.ok){$('#adjP').value='';await adStatus(1);toast('Панель введена в домен '+ADS.domain)}}
 finally{$('#adjGo').disabled=false}});
let GITEMS=[],GM='',GT='u';const GSEL={u:new Map(),d:new Map()};
async function grpTab(){const g=await api('/admin/api/groups');GITEMS=g.items;await rolesLoad();
 $('#gb').innerHTML=GITEMS.map(x=>`<tr><td class="id">${esc(x.name)}</td><td><input class="note gnote" data-n="${esc(x.name)}" value="${esc(x.note)}" placeholder="—" maxlength="300" title="Заметка — кликните и пишите; сохраняется при выходе из поля или Enter"></td><td>${roleSel('grole',x.name,x.role,false)}${x.can_connect||x.can_password?'<span class="chip w" title="Старые отдельные галочки">+ отдельные права</span>':''}</td><td>${x.users}</td><td>${x.devices}</td>
 <td><div class="acts"><button class="p" data-g="mem" data-n="${esc(x.name)}">Состав</button><button data-g="ren" data-n="${esc(x.name)}">Переименовать</button><button data-g="inv" data-n="${esc(x.name)}" title="Ссылка и код, чтобы компьютер при установке сразу попал в эту группу">Приглашение</button><button class="d" data-g="del" data-n="${esc(x.name)}">✕</button></div></td></tr>`).join('')||'<tr><td colspan="5" class="mut">Групп пока нет — создайте первую</td></tr>'}
async function gpost(body){const r=await fetch('/admin/api/groups',{method:'POST',headers:H,body:JSON.stringify(body)});if(!r.ok){let d={};try{d=await r.json()}catch(_){}toast(d.detail||('Ошибка '+r.status));return false}return true}
$('#gf').onsubmit=async e=>{e.preventDefault();if(await gpost({name:$('#gName').value.trim(),note:$('#gNote').value})){$('#gf').reset();toast('Группа создана');grpTab();groups()}};
