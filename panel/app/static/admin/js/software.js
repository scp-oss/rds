// RDS-панель, админка: вкладка «ПО»: каталог, загрузка установщиков, задания.
// Обычный скрипт (общая область видимости с остальными частями); порядок подключения — в templates/admin.html.
// ---------------------------------------------------------------- программы
const PLAT={windows:'Windows',linux:'Linux',mac:'macOS'};var SWOS='windows';try{const v=localStorage.getItem('rds_swos');if(PLAT[v])SWOS=v}catch(e){}
const KINDS={windows:[['msi','MSI (тихая установка)'],['exe','EXE (свои параметры)'],['winget','winget (ID пакета)'],['ps1','Скрипт PowerShell']],
 linux:[['pkg','Пакет (apt / dnf / zypper / pacman)'],['script','Скрипт bash']],mac:[['macpkg','PKG'],['script','Скрипт']]};
const SRCT={msi:'Ссылка на MSI (или перетащите файл в область выше)',exe:'Ссылка на EXE (или перетащите файл в область выше)',macpkg:'Ссылка на PKG (или перетащите файл в область выше)',winget:'ID пакета winget, например 7zip.7zip',pkg:'Пакеты через пробел, например htop curl',ps1:'Текст скрипта PowerShell',script:'Текст скрипта'};
const ARGP={msi:'к «/qn /norestart», например INSTALLDIR="C:\\\\App"',exe:'например /S, /quiet /norestart, /VERYSILENT',winget:'доп. параметры winget',pkg:'доп. параметры менеджера пакетов',ps1:'',script:'аргументы скрипта',macpkg:''};
const devPlat=o=>{o=String(o||'').toLowerCase();return /windows/.test(o)?'windows':/^mac|macos/.test(o)?'mac':o?'linux':''};
let PKGS=[],JOBS=[];
// действия плагинов с catalog:true — отдельные «типы установки» (Microsoft Office [плагин])
const plugKinds=pl=>(typeof PLUG!='undefined'?PLUG:[]).flatMap(p=>p.actions.filter(a=>a.catalog&&a.platforms.includes(pl)).map(a=>['plugin:'+p.id+'/'+a.id,p.title+' [плагин]']));
function pKinds(sel){const pl=$('#pPlat').value;$('#pKind').innerHTML=[...KINDS[pl],...plugKinds(pl)].map(([k,t])=>`<option value="${k}">${t}</option>`).join('');if(sel)$('#pKind').value=sel;pForm()}
const plugAct=k=>{const m=/^plugin:([^/]+)\/(.+)$/.exec(k||'');if(!m||typeof PLUG=='undefined')return null;const p=PLUG.find(x=>x.id==m[1]),a=p&&p.actions.find(x=>x.id==m[2]);return a?{p,a}:null};
let PPVALS=null;   // сохранённые параметры плагина при «Изменить»
const softOn=()=>typeof PLUG!='undefined'&&PLUG.some(p=>p.id=='finder');
const ARGQ={exe:[['nsis','NSIS','/S'],['inno','Inno Setup','/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'],['is','InstallShield','/s /v"/qn"'],['wix','WiX / MSI-обёртка','/quiet /norestart'],['sq','Squirrel / Electron','--silent'],['ai','Advanced Installer','/exenoui /qn ADDLOCAL=ALL']],
 msi:[['all','для всех пользователей','ALLUSERS=1'],['nr','без перезагрузки','REBOOT=ReallySuppress'],['dir','папка установки','INSTALLDIR="C:\\Program Files\\App"']]};
let PDET='';
function pArgsChips(){const k=$('#pKind').value,L=ARGQ[k]||[];$('#pArgsC').innerHTML=L.map(([id,t,v])=>`<button type="button" data-av="${esc(v)}" class="${id==PDET?'on':''}" title="${esc(v)}">${esc(t)}${id==PDET?' ✓':''}</button>`).join('');if(!L.length)$('#pArgsI').textContent=''}
$('#pArgsC').onclick=e=>{const b=e.target.closest('[data-av]');if(!b)return;const v=b.dataset.av,a=$('#pArgs');
 if($('#pKind').value=='exe')a.value=v;else if(!(' '+a.value+' ').includes(' '+v+' '))a.value=(a.value.trim()+' '+v).trim();a.focus()};
// узнать, чем собран EXE: сигнатуры известных установщиков, иначе — какие ключи встречаются в файле
async function pDetect(f){PDET='';$('#pArgsI').textContent='';if(!/\.exe$/i.test(f.name))return pArgsChips();
 $('#pArgsI').textContent='смотрю, чем собран установщик…';
 let txt='';try{const buf=await f.slice(0,Math.min(f.size,160*1048576)).arrayBuffer();txt=new TextDecoder('latin1').decode(new Uint8Array(buf))}catch(e){$('#pArgsI').textContent='';return pArgsChips()}
 const has=w=>txt.includes(w)||txt.includes(w.split('').join('\0'));
 const sig=[['ai','Advanced Installer'],['ai','Caphyon'],['wix','.wixburn'],['inno','Inno Setup Setup Data'],['inno','InnoSetupVersion'],['nsis','Nullsoft Install System'],['nsis','NullsoftInst'],['is','InstallShield'],['sq','SquirrelSetup']];
 for(const [id,w] of sig)if(has(w)){PDET=id;break}
 const pn=peStr(txt,'ProductName')||peStr(txt,'FileDescription');if(pn&&$('#pFile').files[0]===f)pSetDet(pn);
 const L=ARGQ.exe,hit=L.find(x=>x[0]==PDET);
 if(hit){$('#pArgsI').textContent='Похоже на '+hit[1]+' — ключ тихой установки: '+hit[2];if(!$('#pArgs').value.trim())$('#pArgs').value=hit[2]}
 else{const found=['/VERYSILENT','/SILENT','--silent','/silent','/quiet','/qn','--quiet','/norestart'].filter(w=>txt.includes(w));
  $('#pArgsI').textContent=found.length?'Тип установщика не узнан. В файле встречаются ключи: '+found.join(' ')+' (часто это и есть тихая установка; проверьте на одном ПК)':'Тип установщика не узнан, ключей тихой установки в файле не видно — уточните у производителя'}
 pArgsChips()}
function pForm(){const k=$('#pKind').value,file=['msi','exe','macpkg'].includes(k),pa=plugAct(k),pl=!!pa||k.startsWith('plugin:');
 ['pSrcL','pArgsW','pPostL','pUkL','pUaL','pFileL','pCfgL'].forEach(i=>{const el=$('#'+i);if(el)el.style.display=pl?'none':''});
 $('#pSoftB').hidden=pl||!file||!softOn();
 const box=$('#pPlug');box.hidden=!pl;
 if(pl){box.innerHTML=pa?`<div class="mut" style="margin:0 0 8px">Настройка «${esc(pa.p.title)}»: эти параметры сохранятся в программе каталога и будут применяться при каждой установке. Удаление с ПК — действием плагина${pa.a.uninstall?'':' (у этого действия его нет)'}.</div>${ppHtml(pa.a.params,PPVALS)}`:'<div class="mut">Плагин выключен — включите его в Настройки → Плагины</div>';
  if(pa&&!$('#pName').value.trim()){$('#pName').value=pa.p.title}if(pa&&!$('#pDet').value.trim()&&pa.p.id=='office')$('#pDet').value='Microsoft Office';return}$('#pSrcT').textContent=SRCT[k]||'Источник';$('#pSrc').rows=['ps1','script'].includes(k)?6:2;
 $('#pFileL').style.display=$('#pPlat').value!='linux'?'':'none';$('#pCfgL').style.display=k=='pkg'?'':'none';$('#pArgs').placeholder=ARGP[k]||'';pArgsChips();
 const uk=$('#pUk').value;$('#pUaT').textContent=uk=='cmd'?'Команда удаления':uk=='script'?'Скрипт удаления':'Доп. параметры удаления';}
$('#pPlat').onchange=()=>pKinds();
// MSI (OLE compound file) → свойства из таблицы Property: ProductName, ProductCode, ProductVersion, Manufacturer
function msiInfo(buf){try{const dv=new DataView(buf),u8=new Uint8Array(buf);if(buf.byteLength<512||dv.getUint32(0,true)!=0xE011CFD0)return null;
 const ss=1<<dv.getUint16(30,true),mss=1<<dv.getUint16(32,true),q=ss/4,nFat=dv.getUint32(44,true),dirS=dv.getUint32(48,true),cut=dv.getUint32(56,true),mfS=dv.getUint32(60,true);
 const off=s=>(s+1)*ss,END=0xFFFFFFFA,fs=[];for(let i=0;i<109&&fs.length<nFat;i++)fs.push(dv.getUint32(76+i*4,true));
 for(let d=dv.getUint32(68,true),k=0;d<END&&fs.length<nFat&&k<1e5;k++){for(let i=0;i<q-1&&fs.length<nFat;i++)fs.push(dv.getUint32(off(d)+i*4,true));d=dv.getUint32(off(d)+(q-1)*4,true)}
 const fat=new Uint32Array(fs.length*q);fs.forEach((s,i)=>{for(let j=0;j<q;j++)fat[i*q+j]=dv.getUint32(off(s)+j*4,true)});
 const chain=s=>{const r=[];while(s<END&&r.length<fat.length){r.push(s);s=fat[s]}return r};
 const big=(s,n)=>{const o=new Uint8Array(n);let p=0;for(const x of chain(s)){if(p>=n)break;const k=Math.min(ss,n-p);o.set(u8.subarray(off(x),off(x)+k),p);p+=k}return o};
 const dc=chain(dirS),db=big(dirS,dc.length*ss),dd=new DataView(db.buffer),E=[];
 for(let o=0;o+128<=db.length;o+=128){const nl=dd.getUint16(o+64,true);let nm='';for(let i=0;i<nl/2-1;i++)nm+=String.fromCharCode(dd.getUint16(o+i*2,true));E.push({nm,t:db[o+66],s:dd.getUint32(o+116,true),n:dd.getUint32(o+120,true)})}
 const ms=big(E[0].s,E[0].n),mf=[];for(const x of chain(mfS))for(let j=0;j<q;j++)mf.push(dv.getUint32(off(x)+j*4,true));
 const mini=(s,n)=>{const o=new Uint8Array(n);let p=0;while(s<END&&p<n){const k=Math.min(mss,n-p);o.set(ms.subarray(s*mss,s*mss+k),p);p+=k;s=mf[s]}return o};
 const B='0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._';
 const dec=n=>{let r='';for(const ch of n){const c=ch.charCodeAt(0);if(c>=0x3800&&c<0x4800){const v=c-0x3800;r+=B[v&63]+B[(v>>6)&63]}else if(c>=0x4800&&c<0x4840)r+=B[c-0x4800];else if(c==0x4840)r+='!';else r+=ch}return r};
 const st=nm=>{const e=E.find(e=>e.t==2&&dec(e.nm)==nm);return e?(e.n<cut?mini(e.s,e.n):big(e.s,e.n)):null};
 const pool=st('!_StringPool'),data=st('!_StringData'),prop=st('!Property');if(!pool||!data||!prop)return null;
 const w=new Uint16Array(pool.buffer,0,pool.length>>1),cp=w[0]|((w[1]&0x7fff)<<16),rs=(w[1]&0x8000)?3:2;
 let td;try{td=new TextDecoder(cp==65001?'utf-8':cp?'windows-'+cp:'windows-1252')}catch(e){td=new TextDecoder('windows-1252')}
 const S=[''];let p=0;for(let i=2;i+1<w.length;){let len=w[i];const ref=w[i+1];if(!len&&!ref){S.push('');i+=2;continue}
  if(!len){len=(w[i+3]<<16)+w[i+2];i+=4}else i+=2;S.push(td.decode(data.subarray(p,p+len)));p+=len}
 const n=prop.length/(2*rs),rd=o=>prop[o]|(prop[o+1]<<8)|(rs==3?prop[o+2]<<16:0),out={};
 for(let i=0;i<n;i++){const k=S[rd(i*rs)],v=S[rd((n+i)*rs)];if(k)out[k]=v}return out}catch(e){return null}}
// MSI: название программы из самого файла → «Имя в Установленное ПО» (по нему панель находит программу на ПК)
let pAutoDet='';
const baseName=n=>{const b=n.replace(/\s+v?\d+(\.\d+)+\b.*$/,'').replace(/[\s\-–(]+$/,'').trim();return b.length>=3?b:n};
function pSetDet(pn){const d=$('#pDet'),b=baseName(pn);if(!d.value.trim()||d.value==pAutoDet){pAutoDet=b;d.value=b}
 const nm=$('#pName');if(!nm.value.trim()||nm.value==pAutoName){pAutoName=pn;nm.value=pn}}
// EXE: строка из свойств файла (VERSIONINFO, UTF-16) — ProductName / FileDescription
function peRsrc(t){const u=o=>t.charCodeAt(o)|(t.charCodeAt(o+1)<<8)|(t.charCodeAt(o+2)<<16)|(t.charCodeAt(o+3)*16777216);
 try{if(t.slice(0,2)!='MZ')return null;const pe=u(0x3c);if(t.slice(pe,pe+4)!='PE\0\0')return null;const n=t.charCodeAt(pe+6)|(t.charCodeAt(pe+7)<<8),opt=t.charCodeAt(pe+20)|(t.charCodeAt(pe+21)<<8);
  for(let s=pe+24+opt,k=0;k<n;k++,s+=40)if(t.slice(s,s+5)=='.rsrc'){const p=u(s+20);return [p,p+u(s+16)]}}catch(e){}return null}
function peStr(t,key){const k=(key+'\0').split('').join('\0')+'\0',r=peRsrc(t)||[0,t.length];let i=r[0]-1;
 while((i=t.indexOf(k,i+1))>=0&&i<r[1]){let p=(i+k.length+3)&~3,s='';
 for(;p+1<t.length&&s.length<=200;p+=2){const c=t.charCodeAt(p)|(t.charCodeAt(p+1)<<8);if(!c)break;s+=String.fromCharCode(c)}
 s=s.replace(/\s+(installer|setup|install|инсталлятор|установщик)$/i,'').trim();if(s.length>=2&&s.length<=200&&!/^[\d.,\s]+$/.test(s)&&!/[$%\[\]{}]/.test(s))return s}return ''}
async function pMsi(f){const i=$('#pArgsI');i.textContent='читаю MSI…';let r=null;try{if(f.size<=400*1048576)r=msiInfo(await f.arrayBuffer())}catch(e){}
 if($('#pFile').files[0]!==f)return;if(!r||!r.ProductName){i.textContent='';return}
 pSetDet(r.ProductName);
 i.textContent='MSI: '+r.ProductName+(r.ProductVersion?' '+r.ProductVersion:'')+(r.Manufacturer?' · '+r.Manufacturer:'')+' — имя в «Установленное ПО» подставлено из файла'}
// файл выбран → тип по расширению, название из имени файла (если не введено своё)
let pAutoName='';
function pNameFrom(fn){let s=fn.replace(/\.[^.]+$/,'');
 s=s.replace(/[-_. ]?(x64|x86|amd64|arm64|win64|win32|64bit|32bit)(?=$|[-_. ])/ig,'');
 s=s.replace(/[-_. ]?v?\d+(\.\d+)+[a-z0-9.\-]*$/i,'');
 s=s.replace(/[-_. ]?(setup|installer|install)$/i,'').replace(/^(setup|install)[-_. ]/i,'');
 return s.replace(/[-_. ]+$/,'').trim()||fn.replace(/\.[^.]+$/,'')}
$('#pFile').onchange=()=>{const f=$('#pFile').files[0];if(!f)return;const ext=(f.name.match(/\.([^.]+)$/)||['',''])[1].toLowerCase();
 const map={msi:['windows','msi'],exe:['windows','exe'],pkg:['mac','macpkg'],ps1:['windows','ps1'],sh:[$('#pPlat').value=='windows'?'linux':$('#pPlat').value,'script']};
 const m=map[ext];if(m){if($('#pPlat').value!=m[0]){$('#pPlat').value=m[0]}pKinds(m[1])}
 const nm=$('#pName');if(!nm.value.trim()||nm.value==pAutoName){pAutoName=pNameFrom(f.name);nm.value=pAutoName}
 if(m&&m[1]=='exe')pDetect(f);else{PDET='';$('#pArgsI').textContent='';pArgsChips()}
 if(m&&m[1]=='msi')pMsi(f);
 if(m&&['ps1','script'].includes(m[1])){const r=new FileReader();r.onload=()=>{$('#pSrc').value=String(r.result).replace(/^\uFEFF/,'');$('#pFile').value='';$('#pFileI').textContent='текст скрипта вставлен из '+f.name};r.readAsText(f)}
 else $('#pFileI').textContent=m?'выбран: '+f.name+' ('+fsz(f.size)+')':'расширение не узнано — выберите тип вручную'};
{const z=$('#pFileL');['dragenter','dragover'].forEach(v=>z.addEventListener(v,e=>{if(e.dataTransfer&&[...e.dataTransfer.types].includes('Files')){e.preventDefault();z.classList.add('over')}}));
 ['dragleave','dragend'].forEach(v=>z.addEventListener(v,()=>z.classList.remove('over')));
 z.addEventListener('drop',e=>{e.preventDefault();z.classList.remove('over');const f=e.dataTransfer.files;if(!f||!f.length)return;const dt=new DataTransfer();dt.items.add(f[0]);$('#pFile').files=dt.files;$('#pFile').dispatchEvent(new Event('change'))});
 // файл, брошенный мимо области, не открывается вместо панели
 ['dragover','drop'].forEach(v=>document.addEventListener(v,e=>{if(e.dataTransfer&&[...e.dataTransfer.types].includes('Files')&&!e.target.closest('#pFileL'))e.preventDefault()}))}$('#pKind').onchange=pForm;$('#pUk').onchange=pForm;
$('#pClear').onclick=()=>{$('#pf').reset();PPVALS=null;pAutoName='';pAutoDet='';PDET='';$('#pArgsI').textContent='';$('#pId').value='';$('#pFileI').textContent='';$('#pPlat').value=SWOS;pKinds()};
function upload(id,file){return new Promise((res,rej)=>{const x=new XMLHttpRequest();x.open('POST','/admin/api/pkgs/'+id+'/file');x.setRequestHeader('X-RDS','1');
 x.setRequestHeader('X-Filename',encodeURIComponent(file.name));x.setRequestHeader('Content-Type','application/octet-stream');
 x.upload.onprogress=e=>{if(e.lengthComputable)$('#pFileI').textContent='загрузка '+Math.round(e.loaded*100/e.total)+'%'};
 x.onload=()=>x.status<300?res(JSON.parse(x.responseText)):rej(new Error(x.status));x.onerror=()=>rej(new Error('сеть'));x.send(file)})}
$('#pf').onsubmit=async e=>{e.preventDefault();
 if($('#pKind').value=='exe'&&!$('#pArgs').value.trim()&&!confirm('Параметры установки EXE не заданы. Установщик запускается от имени системы, его окно никто не увидит — без ключей тихой установки (/S, /quiet, /VERYSILENT…) он будет ждать и через 30 мин будет остановлен. Сохранить так?'))return;
 if(!['msi','exe','macpkg'].includes($('#pKind').value)&&$('#pFile').files[0]){$('#pFile').value=''}
 const pk=$('#pKind').value,pa=plugAct(pk);let pv=null;if(pk.startsWith('plugin:')){if(!pa){toast('Плагин выключен');return}const [v,bad]=ppRead($('#pPlug'));if(bad){toast('Выберите: '+bad);return}pv=v}
 const body={id:+$('#pId').value||0,name:$('#pName').value.trim(),platform:$('#pPlat').value,kind:pv?'plugin':pk,source:pv?pk.slice(7):$('#pSrc').value,
 install_args:pv?JSON.stringify(pv):$('#pArgs').value,config:$('#pCfg').value,post_script:$('#pPost').value,uninstall_kind:$('#pUk').value,uninstall_args:$('#pUa').value,detect_name:$('#pDet').value,note:$('#pNote').value};
 const r=await fetch('/admin/api/pkgs',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));if(!r.ok){toast(d.detail||('Ошибка '+r.status));return}
 const f=$('#pFile').files[0];if(f){try{const u=await upload(d.id,f);toast('Сохранено, файл '+u.file_name+' загружен')}catch(err){toast('Программа сохранена, но файл не загрузился: '+err.message)}}else toast('Сохранено');
 $('#pClear').click();swTab()};
const fsz=n=>n>=1073741824?(n/1073741824).toFixed(1)+' ГБ':n>=1048576?(n/1048576).toFixed(1)+' МБ':Math.round(n/1024)+' КБ';
async function swTab(){const d=await api('/admin/api/pkgs');PKGS=d.pkgs;if(!$('#swInv').hidden)invLoad();
 $('#pb').innerHTML=PKGS.filter(p=>p.platform==SWOS).map(p=>{const kn=p.kind=='plugin'?[0,(plugAct('plugin:'+p.source)||{p:{title:'плагин'}}).p.title+' [плагин]']:(KINDS[p.platform]||[]).find(k=>k[0]==p.kind);const pa=p.kind=='plugin'?plugAct('plugin:'+p.source):null;let pvs={};try{pvs=p.kind=='plugin'?JSON.parse(p.install_args||'{}'):{}}catch(_){}
  const src=p.kind=='plugin'?`🧩 <span class="chip">плагин</span> ${pa?esc(pa.a.params.map(x=>{const v=[].concat(pvs[x.id]||[]).map(i=>(x.items.find(y=>y.id==i)||{}).title||i);return v.length?x.title+': '+v.join(', '):''}).filter(Boolean).join(' · ')):'<span class="mut">плагин выключен</span>'}`:p.file_name?`📦 ${esc(p.file_name)} <span class="mut">${fsz(p.file_size)}</span>`:String(p.source||'').startsWith('soft:')?`📁 ${esc(p.source.slice(5))} <span class="mut">хранилище</span>`:(['ps1','script'].includes(p.kind)?'<span class="mut">скрипт</span>':esc((p.source||'').slice(0,80)));
  return `<tr><td><b>${esc(p.name)}</b>${p.note?`<div class="mut">${esc(p.note)}</div>`:''}</td><td>${PLAT[p.platform]||p.platform}</td><td>${kn?esc(kn[1]):esc(p.kind)}</td><td style="word-break:break-all">${src||'<span class="mut">—</span>'}</td>
  <td><div class="acts"><button class="${GACT=='uninstall'?'d':'p'}" data-pa="deploy" data-p="${p.id}" title="${GACT=='uninstall'?'Удалить с выбранных компьютеров':'Установить / обновить на выбранных компьютерах'}">🖥 Компьютеры…</button><button data-pa="edit" data-p="${p.id}">Изменить</button><button class="d" data-pa="del" data-p="${p.id}" title="Убрать из каталога">✕</button></div></td></tr>`}).join('')||'<tr><td colspan="5" class="mut">Для '+PLAT[SWOS]+' в каталоге пока нет программ — добавьте формой выше</td></tr>';
 jobsLoad()}
const JST={queued:'в очереди',running:'выполняется…',ok:'готово',error:'ошибка',canceled:'отменено'},JACT={install:'установка',upgrade:'обновление',uninstall:'удаление'};
let JSKEW=0;
const JSTAGE={download:'Скачивание',unpack:'Распаковка',remove:'Удаление старой версии',install:'Установка',prepare:'Подготовка'};
function jobProg(j){if(j.status!='running'||!j.progress)return '';const [st,pc,eta,t0,...tx]=String(j.progress).split('|'),p=+pc,e=+eta,n=Date.now()/1000+JSKEW,old=j.progress_at&&n-j.progress_at>90;
 let rest=p>=0?etaTxt(e>=0?e-(n-(j.progress_at||n)):-1):(e>=0&&+t0?(()=>{const r=+t0+e-n;return r>0?etaTxt(r,true):'дольше обычного'})():'');
 return `<div class="jprog" style="margin-top:4px;font-size:12px"><span>${esc(JSTAGE[st]||st)}${p>=0?' '+p+'%':''}${rest?(rest=='дольше обычного'?' · дольше обычного':' · осталось '+rest):''}</span>${old?' <span class="mut">(нет вестей '+Math.round((n-j.progress_at)/60)+' мин)</span>':''}
 <div style="height:4px;background:rgba(127,127,127,.2);border-radius:2px;margin-top:3px;max-width:260px"><div style="height:4px;border-radius:2px;background:var(--acc,#3b82f6);width:${p>=0?Math.min(100,p):100}%;${p<0?'opacity:.35':''}"></div></div>${tx.length?`<div class="mut">${esc(tx.join('|'))}</div>`:''}</div>`}
async function jobsLoad(){const d=await api('/admin/api/jobs?limit=200');JOBS=d.jobs;if(!all.length&&JOBS.length&&(jobsLoad.w=(jobsLoad.w||0)+1)<10){setTimeout(jobsLoad,400);return}   // ОС компьютеров ещё не известна — не мигать заданиями других ОС
if(d.now)JSKEW=d.now-Date.now()/1000;const t=x=>x?new Date(x*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'—';
 $('#jb').innerHTML=JOBS.filter(j=>{const x=all.find(y=>y.id==j.device_id);return !x||devPlat(x.os)==SWOS}).map(j=>`<tr><td style="white-space:nowrap">${t(j.created_at)}</td><td>${esc(j.hostname||j.device_id)} <span class="mut">${esc(j.device_id)}</span></td><td>${esc(j.pkg_name)}</td><td>${JACT[j.action]||esc(j.action)}</td>
 <td><span class="jst ${j.status}">${JST[j.status]||esc(j.status)}</span>${j.status=='running'&&j.started_at&&j.tmo?` <span class="jcd mut" data-dl="${j.started_at+j.tmo*60}" title="Если установщик не закончит за ${j.tmo} мин, агент остановит его"></span>`:''}${jobProg(j)}</td><td class="mut" style="max-width:360px;word-break:break-word">${esc(j.msg||'')}</td><td>${j.has_log?`<button data-jl="${j.id}" title="Вывод задания с компьютера (хранится несколько дней)">Лог</button> `:''}${j.status=='queued'||j.status=='running'?`<button data-jc="${j.id}" data-run="${j.status=='running'?1:0}">Отменить</button>`:''}</td></tr>`).join('')||'<tr><td colspan="7" class="mut">Заданий для этой ОС ещё не было</td></tr>';jcdTick()}
setInterval(()=>{if(!document.hidden&&!$('#tabSw').hidden)jobsLoad()},5000);
function jcdTick(){const n=Date.now()/1000+JSKEW;document.querySelectorAll('#jb .jcd').forEach(el=>{const r=Math.round(+el.dataset.dl-n);
 el.textContent=r>0?'· тайм-аут через '+(r>=3600?Math.floor(r/3600)+':'+String(Math.floor(r%3600/60)).padStart(2,'0'):Math.floor(r/60))+':'+String(r%60).padStart(2,'0'):'· тайм-аут истёк, ждём ответ агента'})}
setInterval(jcdTick,1000);
// вкладка «ПО»: разделы и сводка установленного
document.querySelectorAll('#swTabs button').forEach(b=>b.onclick=()=>{try{localStorage.setItem('rds_swst',b.dataset.st)}catch(e){}document.querySelectorAll('#swTabs button').forEach(x=>x.classList.toggle('on',x==b));
 $('#swInv').hidden=b.dataset.st!='inv';$('#swCat').hidden=b.dataset.st!='cat';$('#swJobs').hidden=b.dataset.st!='jobs';if(b.dataset.st=='inv')invLoad();if(b.dataset.st=='jobs')jobsLoad()});
let INV=null,INVQ='',INVP=SWOS,INVOPEN=new Set();
async function invLoad(){try{INV=await api('/admin/api/software')}catch(e){return}invRender()}
function invMatch(it){const n=it.n.toLowerCase();return (PKGS||[]).find(p=>{const d=((p.detect_name||p.name)||'').toLowerCase().trim();return p.kind!='plugin'&&p.platform==it.plat&&d&&n.startsWith(d)})}
function invRender(){if(!INV)return;const q=INVQ.toLowerCase(),nd=INV.no_data||[];
 $('#invMiss').hidden=!nd.length;
 if(nd.length)$('#invMiss').innerHTML=`<b>Нет данных о ПО: ${nd.length} ПК</b> (${nd.slice(0,15).map(d=>esc(d.hostname||d.id)).join(', ')}${nd.length>15?' …':''}) — старый агент или данные ещё не собраны. Один раз выполните на таком ПК от администратора: Windows — <code style="user-select:all">${esc(INV.cmd_win)}</code>, Linux / macOS — <code style="user-select:all">${esc(INV.cmd_unix)}</code>`;
 const items=INV.items.filter(it=>(!INVP||it.plat==INVP)&&(!q||(it.n+' '+(it.p||'')).toLowerCase().includes(q)));
 $('#invC').textContent=items.length+' программ'+(items.length>400?' — показаны первые 400, уточните поиск':'');
 $('#invB').innerHTML=items.slice(0,400).map(it=>{const k=it.plat+'|'+it.n,pk=invMatch(it),vs=Object.entries(it.versions).sort((a,b)=>b[1]-a[1]),open=INVOPEN.has(k);
  const vers=vs.map(([v,c])=>esc(v||'—')+(vs.length>1?' <span class="mut">×'+c+'</span>':'')).join(', ');
  return `<tr><td><b>${esc(it.n)}</b>${it.p?`<div class="mut">${esc(it.p)}</div>`:''}</td><td>${PLAT[it.plat]||esc(it.plat||'—')}</td><td class="id" style="font-size:12px;font-weight:500">${vers}</td>
  <td><button data-iv="tog" data-k="${esc(k)}">${it.devices.length} ПК ${open?'▴':'▾'}</button></td>
  <td><div class="acts">${(()=>{const pi=typeof plugInv=='function'?plugInv(it.n):null;return pi?`<span class="chip" title="Удаление — действием плагина «${esc(pi.p.title)}»">плагин</span><button class="d" data-plug="${esc(pi.p.id)}/${esc(pi.a.id)}" data-ids="${esc(it.devices.map(d=>d.id).join(','))}">Удалить…</button>`:(pk?`<button data-iv="upgrade" data-k="${esc(k)}" title="Обновить из каталога: ${esc(pk.name)}">Обновить…</button>`:'')+`<button class="d" data-iv="uninstall" data-k="${esc(k)}">Удалить…</button>`})()}</div></td></tr>`+
  (open?`<tr><td colspan="5">${it.devices.map(d=>{const x=all.find(y=>y.id==d.id)||{};return `<span style="display:inline-flex;gap:5px;align-items:center;margin:2px 12px 2px 0;font-size:13px"><span class="dot ${x.online?'on':''}"></span>${esc(d.hostname||d.id)} <span class="mut">${esc(d.v||'')}</span></span>`}).join('')}</td></tr>`:'')}).join('')||'<tr><td colspan="5" class="mut">Ничего не найдено</td></tr>'}
$('#invQ').oninput=()=>{INVQ=$('#invQ').value.trim();invRender()};function swOsMark(){document.querySelectorAll('#swOs button').forEach(x=>x.classList.toggle('on',x.dataset.os==SWOS))}swOsMark();
document.querySelectorAll('#swOs button').forEach(b=>b.onclick=()=>{SWOS=INVP=b.dataset.os;try{localStorage.setItem('rds_swos',SWOS)}catch(e){}swOsMark();invRender();if(!$('#pId').value){$('#pPlat').value=SWOS;pKinds()}swTab()});
if(!$('#pId').value){$('#pPlat').value=SWOS;pKinds()}$('#invR').onclick=()=>invLoad();
$('#invB').addEventListener('click',e=>{const b=e.target.closest('button[data-iv]');if(!b||!INV)return;const it=INV.items.find(x=>x.plat+'|'+x.n==b.dataset.k);if(!it)return;
 if(b.dataset.iv=='tog'){INVOPEN.has(b.dataset.k)?INVOPEN.delete(b.dataset.k):INVOPEN.add(b.dataset.k);invRender();return}
 const ids=it.devices.map(d=>d.id);
 if(b.dataset.iv=='uninstall'){openDeploy({name:it.n,action:'uninstall',byname:true,only:ids});return}
 if(b.dataset.iv=='upgrade'){const pk=invMatch(it);if(pk)openDeploy({pkg:pk,action:'upgrade',only:ids})}});
$('#jClr').onclick=async()=>{
 if(!confirm('Очистить историю заданий для '+PLAT[SWOS]+'?\n\nУдалятся завершённые задания (выполнено, ошибка, отменено). Выполняющиеся и ожидающие останутся. Запись об очистке сохранится в журнале действий.'))return;
 const r=await fetch('/admin/api/jobs/clear',{method:'POST',headers:H,body:JSON.stringify({platform:SWOS})});const d=await r.json().catch(()=>({}));
 toast(r.ok?(d.deleted?'Удалено заданий: '+d.deleted:'Завершённых заданий нет'):(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));jobsLoad()};
$('#jb').addEventListener('click',async e=>{const l=e.target.closest('button[data-jl]');if(l){let d;try{d=await api('/admin/api/jobs/'+l.dataset.jl+'/log')}catch(_){toast('Лог уже удалён');return}
  const j=JOBS.find(x=>x.id==l.dataset.jl)||{};
  $('#dpc').innerHTML=`<h3>Лог задания</h3><p class="sub">${esc(j.hostname||j.device_id||'')} · ${esc(j.pkg_name||'')} · ${esc(j.msg||'')} — хранится ${d.days} дн. после выполнения</p>
  <pre style="max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word;background:var(--bg2,rgba(127,127,127,.08));padding:10px;border-radius:8px;font-size:12px">${esc(d.log||'пусто')}</pre>
  <div class="row"><button id="dlCopy">Копировать</button><button id="dpNo">Закрыть</button></div>`;$('#dpm').classList.add('on');
  $('#dlCopy').onclick=()=>{navigator.clipboard.writeText(d.log||'').then(()=>toast('Скопировано'),()=>toast('Не удалось скопировать'))};return}
 const b=e.target.closest('button[data-jc]');if(!b)return;const run=b.dataset.run=='1';
 if(!confirm(run?'Отменить выполняющееся задание?\n\nАгент остановит установщик на ПК в течение 30 секунд (старые агенты — только по тайм-ауту). Программа может остаться установленной частично.':'Отменить задание?'))return;
 const r=await fetch('/admin/api/jobs/'+b.dataset.jc+'/cancel',{method:'POST',headers:H});const d=await r.json().catch(()=>({}));
 toast(r.ok?(d.running?'Отменено — агент остановит установщик':'Отменено'):(typeof d.detail=='string'?d.detail:'Ошибка '+r.status));jobsLoad()});
let GACT='auto';
$('#gAct').onclick=e=>{const a=e.target.closest('[data-a]');if(!a)return;GACT=a.dataset.a;$('#gAct').querySelectorAll('button').forEach(x=>x.classList.toggle('on',x===a));
 document.querySelectorAll('#pb [data-pa=deploy]').forEach(b=>{b.className=GACT=='uninstall'?'d':'p';b.title=GACT=='uninstall'?'Удалить с выбранных компьютеров':'Установить / обновить на выбранных компьютерах'})};
$('#pb').addEventListener('click',async e=>{const b=e.target.closest('button[data-pa]');if(!b)return;const p=PKGS.find(x=>x.id==b.dataset.p);if(!p)return;
 if(b.dataset.pa=='edit'){$('#pId').value=p.id;$('#pName').value=p.name;$('#pPlat').value=p.platform;$('#pDet').value=p.detect_name||'';if(p.kind=='plugin'){try{PPVALS=JSON.parse(p.install_args||'{}')}catch(_){PPVALS={}}}else PPVALS=null;pKinds(p.kind=='plugin'?'plugin:'+p.source:p.kind);$('#pSrc').value=p.source||'';$('#pArgs').value=p.install_args||'';$('#pCfg').value=p.config||'';$('#pPost').value=p.post_script||'';
  $('#pUk').value=p.uninstall_kind||'';$('#pUa').value=p.uninstall_args||'';$('#pDet').value=p.detect_name||'';pAutoDet='';$('#pNote').value=p.note||'';$('#pFileI').textContent=p.file_name?'сейчас: '+p.file_name+' — выберите файл, чтобы заменить':(String(p.source||'').startsWith('soft:')?'из хранилища: '+p.source.slice(5):'');pForm();$('#pName').focus();return}
 if(b.dataset.pa=='del'){if(!confirm('Убрать «'+p.name+'» из каталога? Задания в очереди будут отменены; на компьютерах программа останется.'))return;await api('/admin/api/pkgs/'+p.id,{method:'DELETE',headers:H});toast('Удалено из каталога');swTab();return}
 openDeploy({pkg:p,action:b.dataset.pa=='deploy'?GACT:b.dataset.pa})});
// выбор компьютеров → подтверждение → задания
let DP=null;
function openDeploy(o){const plat=o.pkg?o.pkg.platform:null;DP={...o,sel:new Set(o.devices||[]),devs:all.filter(x=>x.source!='hbbs'&&(!plat||devPlat(x.os)==plat)&&(!o.only||o.only.includes(x.id))),q:''};
 if(o.devices)return dpConfirm();dpPick();$('#dpm').classList.add('on')}
function dpTitle(){const w={install:'Установить',upgrade:'Обновить',uninstall:'Удалить',auto:'Установить / обновить'}[DP.action];return w+' «'+(DP.pkg?DP.pkg.name:DP.name)+'»'}
function dpPick(){const q=DP.q.toLowerCase(),gs=[...new Set(DP.devs.flatMap(x=>x.groups||[]))].sort((a,b)=>a.localeCompare(b,'ru'));
 const list=DP.devs.filter(x=>!q||[x.id,x.hostname,x.note,(x.groups||[]).join(' ')].join(' ').toLowerCase().includes(q));
 $('#dpc').innerHTML=`<h3>${esc(dpTitle())}</h3><p class="sub">Выберите компьютеры${DP.pkg?' ('+PLAT[DP.pkg.platform]+' — другие ОС не показаны)':''}. Группа — отметить все её компьютеры.</p>
 ${DP.pkg&&['auto','uninstall','install','upgrade'].includes(DP.action)?`<div class="seg" id="dpAct" style="margin:0 0 10px"><button type="button" data-a="auto" class="${DP.action!='uninstall'?'on':''}">Установить / обновить</button><button type="button" data-a="uninstall" class="${DP.action=='uninstall'?'on':''}">Удалить</button></div>`:''}
 ${gs.length?`<div class="gchips">${gs.map(g=>`<button type="button" data-dg="${esc(g)}">${esc(g)}</button>`).join('')}<button type="button" data-dg="*">все</button><button type="button" data-dg="-">снять</button></div>`:''}
 <input type="search" id="dpQ" placeholder="Поиск" value="${esc(DP.q)}"><div class="dl">${list.map(x=>`<label><input type="checkbox" value="${esc(x.id)}" ${DP.sel.has(x.id)?'checked':''}><span class="dot ${x.online?'on':''}"></span><span class="id">${esc(x.id)}</span><span>${esc(x.hostname)}${x.note?` <span class="mut">📝 ${esc(x.note)}</span>`:''}</span>${(x.groups||[]).length?`<span class="own" style="color:var(--mut)">${esc(x.groups.join(', '))}</span>`:''}</label>`).join('')||'<div class="mut" style="padding:10px">Подходящих компьютеров нет</div>'}</div>
 <div class="row"><span class="mut" style="margin-right:auto;align-self:center">Выбрано: ${DP.sel.size}</span><button id="dpNo">Отмена</button><button class="p" id="dpNext" ${DP.sel.size?'':'disabled'}>Далее</button></div>`;
 const qi=$('#dpQ');qi.oninput=()=>{DP.q=qi.value;const pos=qi.selectionStart;dpPick();const n=$('#dpQ');n.focus();n.setSelectionRange(pos,pos)}}
function dpConfirm(){const ids=[...DP.sel],names=ids.map(i=>{const x=all.find(y=>y.id==i)||{};return `<li>${esc(x.hostname||'—')} <span class="mut">${esc(i)}${x.online?'':' · не в сети — выполнится, когда ПК включится'}</span></li>`});
 const un=DP.action=='uninstall';
 $('#dpc').innerHTML=`<h3>${esc(dpTitle())} на ${ids.length} ${ids.length==1?'компьютере':'компьютерах'}?</h3>
 <p class="sub">${un?'<b style="color:var(--err)">Программа будет удалена.</b> ':''}Агент выполнит задание в течение минуты от имени SYSTEM / root${un?'':'; пользователь может увидеть окна установщика, если программа их показывает'}.${DP.action=='auto'?' Где программа уже стоит — она будет обновлена, где нет — установлена.':''}</p>
 ${DP.byname?`<label class="mut" style="display:grid;gap:4px;font-size:13px">Доп. параметры удаления (необязательно; для EXE-деинсталляторов, например /S)<input type="text" id="dpArgs" style="padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit"></label>`:''}
 <ul class="cl">${names.slice(0,40).join('')}${names.length>40?`<li class="mut">… и ещё ${names.length-40}</li>`:''}</ul>
 <div class="row">${DP.byname?'':'<button id="dpBack">Назад</button>'}<button id="dpNo">Отмена</button><button class="${un?'d':'p'}" id="dpGo">${un?'Удалить':'Подтвердить'}</button></div>`;$('#dpm').classList.add('on')}
$('#dpc').addEventListener('change',e=>{if(e.target.type=='checkbox'){e.target.checked?DP.sel.add(e.target.value):DP.sel.delete(e.target.value);const c=$('#dpc .row .mut');if(c)c.textContent='Выбрано: '+DP.sel.size;$('#dpNext').disabled=!DP.sel.size}});
$('#dpc').addEventListener('click',async e=>{const t=e.target;const g=t.closest('[data-dg]');const da=t.closest('#dpAct [data-a]');if(da){DP.action=da.dataset.a;dpPick();return}
 if(g){const v=g.dataset.dg;DP.devs.forEach(x=>{if(v=='*'||(x.groups||[]).includes(v))DP.sel.add(x.id);if(v=='-')DP.sel.delete(x.id)});dpPick();return}
 if(t.id=='dpNo'){$('#dpm').classList.remove('on');return}if(t.id=='dpNext'){dpConfirm();return}if(t.id=='dpBack'){dpPick();return}
 if(t.id=='dpGo'){t.disabled=true;const body=DP.pkg?{package_id:DP.pkg.id,action:DP.action,devices:[...DP.sel]}:{action:'uninstall',name:DP.name,args:($('#dpArgs')||{}).value||'',devices:[...DP.sel]};
  const r=await fetch('/admin/api/jobs',{method:'POST',headers:H,body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));
  $('#dpm').classList.remove('on');toast(r.ok?('Поставлено заданий: '+d.queued+(d.installs!=null?' (установка: '+d.installs+', обновление: '+d.upgrades+')':'')+(d.skipped&&d.skipped.length?' · пропущено (другая ОС): '+d.skipped.length:'')):(d.detail||'Ошибка '+r.status));if(!$('#tabSw').hidden)jobsLoad()}});
$('#dpx').onclick=()=>$('#dpm').classList.remove('on');$('#dpm').addEventListener('click',e=>{if(e.target.id=='dpm'&&DOWN==e.target)$('#dpm').classList.remove('on')});
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#dpm').classList.remove('on')});
// «Удалить» в окне «Установленное ПО» и «Обновить данные сейчас» в Hardware
$('#hwm').addEventListener('click',async e=>{const d=e.target.closest('[data-swdel]');
 if(d){$('#hwm').classList.remove('on');openDeploy({name:d.dataset.swdel,action:'uninstall',byname:true,devices:[d.dataset.id]});return}
 if(e.target.id=='hwAkBind'){const id=e.target.dataset.id;const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/agent-bind',{method:'POST',headers:H});const j=await r.json().catch(()=>({}));toast(r.ok?'Окно привязки открыто на 15 минут':(j.detail&&j.detail.msg||j.detail||'Ошибка '+r.status));return}
 if(e.target.id=='hwAkReset'){const id=e.target.dataset.id;if(!confirm('Сбросить ключ агента этого ПК? Агент, который первым обратится к панели в течение часа, получит новый ключ. Делайте это только после переустановки системы на ПК.'))return;
  const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/agent-reset',{method:'POST',headers:H});const j=await r.json().catch(()=>({}));toast(r.ok?'Привязка сброшена: окно открыто на час':(j.detail||'Ошибка '+r.status));return}
 if(e.target.id=='hwAkRevoke'){const id=e.target.dataset.id;if(!confirm('Отозвать привязку агента этого ПК? Ключ агента будет удалён, и панель перестанет принимать агент этого ПК (данные, задания, команды), пока вы не нажмёте «Разрешить привязку». RustDesk на ПК продолжит работать.'))return;
  const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/agent-revoke',{method:'POST',headers:H});const j=await r.json().catch(()=>({}));toast(r.ok?'Привязка отозвана':(j.detail&&j.detail.msg||j.detail||'Ошибка '+r.status));if(r.ok&&typeof openHw=='function')openHw(id);return}
 if(e.target.id=='hwRefresh'){const id=e.target.dataset.id,x=all.find(y=>y.id==id)||{};if(!confirm('Обновить данные '+(x.hostname||id)+'? Агент соберёт их в течение минуты.'))return;
  const r=await fetch('/admin/api/devices/'+encodeURIComponent(id)+'/refresh',{method:'POST',headers:H});const j=await r.json().catch(()=>({}));
  toast(r.ok?(j.agent_ok?'Запрошено — данные обновятся в течение минуты':'Запрошено, но агент давно не отвечал — данные придут, когда он выйдет на связь'):(j.detail||'Ошибка '+r.status))}});
// «📁 Из хранилища…»: установщик, уже лежащий в «Хранилище ПО» (плагин «Просмотр хранилища»)
let SPK='';
async function softPick(path){SPK=path||'';let d;try{d=await api('/admin/api/soft?path='+encodeURIComponent(SPK))}catch(e){toast('Хранилище недоступно');return}
 const ext={msi:/\.msi$/i,exe:/\.exe$/i,macpkg:/\.pkg$/i},k=$('#pKind').value,any=/\.(msi|exe|pkg)$/i,up=SPK.includes('/')?SPK.slice(0,SPK.lastIndexOf('/')):'';
 $('#dpc').innerHTML=`<h3>Установщик из хранилища</h3><p class="sub">Папка: /${esc(SPK)} · подходят .msi, .exe, .pkg (сейчас выбран тип ${esc(k)})</p>
 <div class="dl" style="max-height:55vh">${SPK?`<label data-sd="${esc(up)}" style="cursor:pointer">⬆ ..</label>`:''}${d.items.map(x=>{const p=(SPK?SPK+'/':'')+x.name;return x.dir?`<label data-sd="${esc(p)}" style="cursor:pointer">📁 ${esc(x.name)}${x.count!=null?` <span class="mut">${x.count}</span>`:''}</label>`:any.test(x.name)?`<label data-sf="${esc(p)}" style="cursor:pointer">📦 ${esc(x.name)} <span class="mut">${x.size!=null?fsz(x.size):''}${x.pkg?' · каталог: '+esc(x.pkg):''}</span></label>`:''}).join('')||'<div class="mut" style="padding:10px">Пусто</div>'}</div>
 <div class="row"><button id="dpNo">Отмена</button></div>`;$('#dpm').classList.add('on')}
$('#pSoftB').onclick=()=>softPick(SPK);
$('#dpc').addEventListener('click',e=>{const dd=e.target.closest('[data-sd]');if(dd){softPick(dd.dataset.sd);return}const f=e.target.closest('[data-sf]');if(!f)return;
 const p=f.dataset.sf,fn=p.split('/').pop(),ext=(fn.match(/\.([^.]+)$/)||['',''])[1].toLowerCase(),m={msi:['windows','msi'],exe:['windows','exe'],pkg:['mac','macpkg']}[ext];
 if(m){if($('#pPlat').value!=m[0])$('#pPlat').value=m[0];pKinds(m[1])}
 $('#pSrc').value='soft:'+p;$('#pFile').value='';$('#pFileI').textContent='из хранилища: '+p;
 const nm=$('#pName');if(!nm.value.trim()||nm.value==pAutoName){pAutoName=pNameFrom(fn);nm.value=pAutoName}
 $('#dpm').classList.remove('on')});
pKinds();
