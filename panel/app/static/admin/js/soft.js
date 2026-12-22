// RDS-панель, админка: «Хранилище ПО» — папки и файлы на сервере (дистрибутивы для заданий).
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
let SF={path:'',items:[],can_up:false,tasks:[]},SFSEL='',SFT=null,SFUP=[];
// расширения от плагинов интерфейса (например, «Просмотр хранилища»): SFX — пункты меню ПКМ (x,путь)→[[подпись,функция],…], SFOPEN — двойной щелчок по файлу (x,путь)→true, если обработал
const SFX=[];let SFOPEN=null;
const sfSize=n=>n==null?'':n<1024?n+' Б':n<1048576?(n/1024).toFixed(1)+' КБ':n<1073741824?(n/1048576).toFixed(1)+' МБ':(n/1073741824).toFixed(2)+' ГБ';
const sfJoin=(a,b)=>a?a+'/'+b:b;
const sfIco=x=>x.virt?'📦':x.dir?'📁':/\.zip$/i.test(x.name)?'🗜':/\.(exe|msi)$/i.test(x.name)?'⚙':/\.(iso|img)$/i.test(x.name)?'💿':'📄';
async function softTab(){await sfLoad(SF.path)}
async function sfLoad(p){let d;try{d=await api('/admin/api/soft?path='+encodeURIComponent(p||''))}catch(e){toast(e.message=='404'?'Папки нет':'Нет доступа к хранилищу');if(p)return sfLoad('');return}
 SF=d;SFSEL='';sfDraw();clearTimeout(SFT);if(SF.tasks.some(t=>!t.fin))SFT=setTimeout(()=>{if(!$('#tabSoft').hidden)sfLoad(SF.path)},2000)}
function sfDraw(){const parts=SF.path?SF.path.split('/'):[];
 $('#sfCrumb').innerHTML=`<a href="#" data-p="">Хранилище</a>`+parts.map((x,i)=>` <span class="mut">›</span> <a href="#" data-p="${esc(parts.slice(0,i+1).join('/'))}">${esc(x)}</a>`).join('');
 $('#sfFree').textContent='Свободно на сервере: '+sfSize(SF.free)+' из '+sfSize(SF.total);
 ['#sfUp','#sfMk'].forEach(s=>$(s).hidden=!SF.can_up);
 const rows=(SF.path?[`<tr data-up="1" class="sfr"><td>⬆</td><td colspan="3"><b>..</b> <span class="mut">на уровень выше</span></td></tr>`]:[]).concat(SF.items.map(x=>
  `<tr class="sfr${x.name==SFSEL?' sel':''}" data-n="${esc(x.name)}" data-d="${x.dir?1:0}"><td>${sfIco(x)}</td><td>${esc(x.name)}${x.virt?` <span class="mut">— установщики из каталога «ПО» (${x.count})</span>`:x.pkg?` <span class="mut">— ${esc(x.pkg)}</span>`:''}</td><td class="mut" style="white-space:nowrap">${x.dir?'':sfSize(x.size)}</td><td class="mut" style="white-space:nowrap">${x.mtime?new Date(x.mtime*1000).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}):''}</td></tr>`));
 $('#sfBody').innerHTML=rows.join('')||'';$('#sfEmpty').hidden=SF.items.length>0;
 const hint=SF.ro?'Только чтение: установщики каталога. Добавить или заменить — в разделе «ПО» → «Каталог».':!SF.path?'WIN, MAC, LINUX — по ОС. Внутри: установщики каталога «ПО» и Packages — для своих дистрибутивов (zip с Office и т. п.).':/^(WIN|MAC|LINUX)\/Packages/.test(SF.path)?'Сюда — дистрибутивы и zip (правой кнопкой — «Распаковать»).':'';
 $('#sfHint').textContent=hint;$('#sfHint').hidden=!hint;
 $('#sfTasks').innerHTML=SF.tasks.map(t=>`<div class="note" style="margin:0 0 6px">🗜 Распаковка ${esc(t.path)}: ${t.err?'<b style="color:#c62828">ошибка — '+esc(t.err)+'</b>':t.fin?'готово':(t.total?Math.floor(100*t.done/t.total)+'%'+(()=>{const sec=Date.now()/1000-(t.t0||0)-(typeof JSKEW!='undefined'?JSKEW:0),e=etaTxt(etaRate(t.done,t.total,sec));return t.t0&&e?' · '+spdTxt(t.done,sec)+' · осталось '+e:''})():'…')}</div>`).join('')+
  SFUP.map(u=>`<div class="note" style="margin:0 0 6px">⬆ ${esc(u.name)}: ${u.err?'<b style="color:#c62828">'+esc(u.err)+'</b>':u.done?'загружен':Math.floor(100*u.have/Math.max(u.total,1))+'% ('+sfSize(u.have)+' из '+sfSize(u.total)+')'+(()=>{const sec=(Date.now()-u.t0)/1000,e=etaTxt(etaRate(u.have,u.total,sec));return e?' · '+spdTxt(u.have,sec)+' · осталось '+e:''})()}</div>`).join('');
 $('#sfDl').disabled=!SFSEL||(SF.items.find(x=>x.name==SFSEL)||{}).dir}
function sfItem(tr){return tr&&tr.dataset.n!=null?SF.items.find(x=>x.name==tr.dataset.n):null}
$('#sfCrumb').addEventListener('click',e=>{const a=e.target.closest('a');if(!a)return;e.preventDefault();sfLoad(a.dataset.p)});
$('#sfBody').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr)return;if(tr.dataset.up){sfLoad(SF.path.split('/').slice(0,-1).join('/'));return}
 SFSEL=tr.dataset.n;document.querySelectorAll('#sfBody tr').forEach(r=>r.classList.toggle('sel',r==tr));$('#sfDl').disabled=tr.dataset.d=='1'});
$('#sfBody').addEventListener('dblclick',e=>{const x=sfItem(e.target.closest('tr'));if(!x)return;if(x.dir)sfLoad(sfJoin(SF.path,x.name));else if(!(SFOPEN&&SFOPEN(x,sfJoin(SF.path,x.name))))sfDownload(x)});
function sfDownload(x){const a=document.createElement('a');a.href='/admin/api/soft/dl?path='+encodeURIComponent(sfJoin(SF.path,x.name));a.download=x.name;document.body.appendChild(a);a.click();a.remove()}
$('#sfDl').onclick=()=>{const x=SF.items.find(y=>y.name==SFSEL);if(x&&!x.dir)sfDownload(x)};
async function sfPost(u,b){const r=await fetch(u,{method:'POST',headers:H,body:JSON.stringify(b)});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(typeof d.detail=='string'?d.detail:'ошибка '+r.status);return d}
$('#sfMk').onclick=async()=>{const n=(prompt('Имя новой папки:')||'').trim();if(!n)return;try{await sfPost('/admin/api/soft/mkdir',{path:SF.path,name:n});sfLoad(SF.path)}catch(e){alert(e.message)}};
// ---- контекстное меню (ПКМ)
function sfMenu(e,x){e.preventDefault();SFSEL=x.name;sfDraw();const m=$('#sfMenu'),p=sfJoin(SF.path,x.name),A=[];
 if(x.dir)A.push(['📂 Открыть',()=>sfLoad(p)]);else A.push(['⬇ Скачать',()=>sfDownload(x)]);
 SFX.forEach(f=>{try{(f(x,p)||[]).forEach(a=>A.push(a))}catch(er){console.error(er)}});
 if(SF.can_up&&/\.zip$/i.test(x.name))A.push(['🗜 Распаковать',async()=>{if(!confirm('Распаковать «'+x.name+'» в папку «'+x.name.replace(/\.zip$/i,'')+'» рядом?'))return;try{await sfPost('/admin/api/soft/unzip',{path:p});toast('Распаковка началась');sfLoad(SF.path)}catch(er){alert(er.message)}}]);
 if(x.pkg)A.push(['📦 Открыть в каталоге «ПО»',()=>{document.querySelector('#nav [data-tab="sw"]')?.click();document.querySelector('#swTabs [data-st="cat"]')?.click()}]);
 if(x.dir)A.push(['Σ Размер папки',async()=>{try{const d=await api('/admin/api/soft/size?path='+encodeURIComponent(p));alert(x.name+': '+sfSize(d.size))}catch(_){}}]);
 if(SF.can_up&&!x.fixed){A.push(['✏ Переименовать',async()=>{const n=(prompt('Новое имя:',x.name)||'').trim();if(!n||n==x.name)return;try{await sfPost('/admin/api/soft/rename',{path:p,name:n});sfLoad(SF.path)}catch(er){alert(er.message)}}]);
  A.push(['🗑 Удалить',async()=>{if(!confirm('Удалить «'+x.name+'»'+(x.dir?' со всем содержимым':'')+'?'))return;try{await sfPost('/admin/api/soft/delete',{path:p});toast('Удалено');sfLoad(SF.path)}catch(er){alert(er.message)}},1])}
 m.innerHTML=A.map((a,i)=>`<button type="button" data-i="${i}"${a[2]?' style="color:#c62828"':''}>${a[0]}</button>`).join('');m.hidden=false;
 const w=m.offsetWidth,h=m.offsetHeight;m.style.left=Math.min(e.clientX,innerWidth-w-8)+'px';m.style.top=Math.min(e.clientY,innerHeight-h-8)+'px';
 m.onclick=ev=>{const b=ev.target.closest('button');if(!b)return;m.hidden=true;A[+b.dataset.i][1]()}}
$('#sfBody').addEventListener('contextmenu',e=>{const x=sfItem(e.target.closest('tr'));if(x)sfMenu(e,x)});
document.addEventListener('click',e=>{if(!e.target.closest('#sfMenu'))$('#sfMenu').hidden=true});
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#sfMenu').hidden=true});
// ---- загрузка частями по 16 МБ, с докачкой после обрыва
$('#sfUp').onclick=()=>$('#sfFile').click();
$('#sfFile').onchange=()=>{const fs=[...$('#sfFile').files];$('#sfFile').value='';sfUpload(fs)};
const sfZone=$('#tabSoft');sfZone.addEventListener('dragover',e=>{if(SF.can_up&&e.dataTransfer&&[...e.dataTransfer.types].includes('Files')){e.preventDefault();sfZone.classList.add('drop')}});
sfZone.addEventListener('dragleave',e=>{if(e.target==sfZone)sfZone.classList.remove('drop')});
sfZone.addEventListener('drop',e=>{sfZone.classList.remove('drop');if(!SF.can_up||!e.dataTransfer.files.length)return;e.preventDefault();sfUpload([...e.dataTransfer.files])});
async function sfUpload(files){const dir=SF.path;
 for(const f of files){if(SF.items.some(x=>x.name==f.name)&&!confirm('«'+f.name+'» уже есть. Заменить?'))continue;
  const u={name:f.name,total:f.size,have:0,done:false,err:'',t0:Date.now()};SFUP.push(u);sfDraw();
  const url=o=>'/admin/api/soft/upload?path='+encodeURIComponent(dir)+'&name='+encodeURIComponent(f.name)+'&total='+f.size+'&offset='+o;
  let fails=0;
  while(!u.done){const end=Math.min(u.have+(16<<20),f.size);
   try{const r=await fetch(url(u.have),{method:'POST',headers:{'X-RDS':'1','Content-Type':'application/octet-stream'},body:f.slice(u.have,end)});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(typeof d.detail=='string'?d.detail:'ошибка '+r.status);
    u.have=d.have;if(d.done||u.have>=f.size&&d.ok)u.done=true;fails=0}
   catch(e){if(/места|Недопустим|413|папка/i.test(e.message)||++fails>8){u.err=e.message;break}await new Promise(r=>setTimeout(r,3000*fails))}
   sfDraw()}
  sfDraw();if(dir==SF.path)await sfLoad(SF.path)}
 setTimeout(()=>{SFUP=SFUP.filter(u=>!u.done);sfDraw()},4000)}
