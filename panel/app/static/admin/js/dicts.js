// RDS-панель, админка: справочники «Локация» и «Телефон».
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---- 1.0.7: локация и телефон ПК (справочники)
let DICTS={location:[],phone:[]};
async function dictLoad(){try{DICTS=await api('/admin/api/dicts')}catch(_){}}
dictLoad().then(()=>{if(typeof fltUi=='function'&&all&&all.length)fltUi()});
function fldPop(anchor,ids,k,cur){document.querySelectorAll('#fldPop').forEach(e=>e.remove());const t={location:'Локация',phone:'Телефон'}[k];
 const p=document.createElement('div');p.id='fldPop';p.className='pop';const dl='dl_'+k;
 p.innerHTML=`<div class="popH">${t}${ids.length>1?' · '+ids.length+' ПК':''}</div><input list="${dl}" id="fldIn" maxlength="120" placeholder="Выберите из списка или впишите новое"><datalist id="${dl}">${(DICTS[k]||[]).map(v=>`<option value="${esc(v)}">`).join('')}</datalist>
 <div class="popB"><button type="button" id="fldClr">Очистить</button><span style="display:flex;gap:6px"><button type="button" id="fldNo">Отмена</button><button type="button" class="p" id="fldOk">Сохранить</button></span></div>`;
 document.body.appendChild(p);const r=anchor.getBoundingClientRect();p.style.left=Math.max(8,Math.min(r.left,innerWidth-316))+'px';p.style.top=Math.min(r.bottom+4,innerHeight-160)+'px';
 const inp=p.querySelector('#fldIn');inp.value=cur||'';inp.focus();inp.select();const close=()=>{p.remove();document.removeEventListener('mousedown',out,true)};
 const out=e=>{if(!p.contains(e.target))close()};setTimeout(()=>document.addEventListener('mousedown',out,true),0);
 const save=async v=>{v=v.trim().replace(/\s+/g,' ');let r;
  if(ids.length==1)r=await fetch('/admin/api/devices/'+encodeURIComponent(ids[0])+'/field',{method:'POST',headers:H,body:JSON.stringify({kind:k,value:v})});
  else r=await fetch('/admin/api/devices-field',{method:'POST',headers:H,body:JSON.stringify({kind:k,value:v,ids})});
  const d=await r.json().catch(()=>({}));if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
  ids.forEach(i=>{const x=all.find(y=>y.id==i);if(x)x[k]=v});if(v&&!(DICTS[k]||[]).includes(v)){(DICTS[k]=DICTS[k]||[]).push(v);DICTS[k].sort((a,b)=>a.localeCompare(b,'ru'))}
  close();fltUi();draw();toast(ids.length>1?`${t}: сохранено для ${d.n} ПК`:`${t} сохранена`)};
 p.querySelector('#fldOk').onclick=()=>save(inp.value);p.querySelector('#fldClr').onclick=()=>save('');p.querySelector('#fldNo').onclick=close;
 inp.addEventListener('keydown',e=>{if(e.key=='Enter'){e.preventDefault();save(inp.value)}if(e.key=='Escape')close()})}
$('#bulkLoc').onclick=e=>{const ids=[...SEL];if(ids.length)fldPop(e.target,ids,'location','')};$('#bulkPh').onclick=e=>{const ids=[...SEL];if(ids.length)fldPop(e.target,ids,'phone','')};
async function dictTab(){await dictLoad();const box=$('#dictBox');box.innerHTML='';
 for(const k of ['location','phone']){const t={location:'Локации',phone:'Телефоны'}[k],n=DICTS[k+'_n']||{},sec=document.createElement('div');
  sec.innerHTML=`<h3 style="margin:10px 0 4px">${t}</h3><div class="dadd"><input id="dAdd_${k}" maxlength="120" placeholder="Новое значение"><button type="button" class="p" data-dk="${k}" data-op="add">Добавить</button></div>
  <div class="dlist">${(DICTS[k]||[]).map(v=>`<div class="di"><span>${esc(v)}</span><span class="mut" style="flex:none">${n[v]?n[v]+' ПК':''}</span><button type="button" data-dk="${k}" data-op="rename" data-v="${esc(v)}">Переименовать</button><button type="button" class="d" data-dk="${k}" data-op="delete" data-v="${esc(v)}">Удалить</button></div>`).join('')||'<span class="mut">Пока пусто</span>'}</div>`;
  box.appendChild(sec)}}
$('#dictBox').addEventListener('click',async e=>{const b=e.target.closest('button[data-op]');if(!b)return;const k=b.dataset.dk,op=b.dataset.op;let body={op};
 if(op=='add'){body.value=$('#dAdd_'+k).value.trim();if(!body.value)return}
 if(op=='rename'){body.value=b.dataset.v;const to=prompt('Новое значение (поменяется у всех ПК):',b.dataset.v);if(to==null||!to.trim()||to.trim()==b.dataset.v)return;body.to=to.trim()}
 if(op=='delete'){body.value=b.dataset.v;if(!confirm('Убрать «'+b.dataset.v+'» из списка? У ПК значение останется.'))return}
 const r=await fetch('/admin/api/dicts/'+k,{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));
 if(!r.ok){toast(typeof d.detail=='string'?d.detail:'Ошибка '+r.status);return}
 if(op=='rename')all.forEach(x=>{if(x[k]==body.value)x[k]=body.to});await dictTab();fltUi();draw();toast('Готово')});
