'use strict';
const $=id=>document.getElementById(id);
const token=document.querySelector('meta[name="compat-token"]').content;
let selection=null,currentFolder='/data',baseFolder='/data',busy=false;
function notice(message,error=false){$('notice').textContent=message;$('notice').className=error?'error':'';$('notice').hidden=false;}
async function api(path,values){
  const options=values?{method:'POST',headers:{'X-Compat-Token':token,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(values)}:{};
  const r=await fetch(path,options);const p=await r.json();if(!r.ok||p.ok===false)throw new Error(p.error||`Request failed (${r.status})`);return p;
}
async function action(fn){if(busy)return;busy=true;document.querySelectorAll('button').forEach(b=>b.disabled=true);try{await fn();}catch(e){notice(e.message,true);}finally{busy=false;document.querySelectorAll('button').forEach(b=>b.disabled=false);syncJobButtons();}}
function tab(name){document.querySelectorAll('.view').forEach(v=>v.hidden=v.id!==`view-${name}`);document.querySelectorAll('.tab').forEach(b=>{const on=b.dataset.tab===name;b.classList.toggle('active',on);b.setAttribute('aria-selected',String(on));});if(name==='backups')action(loadJobs);if(name==='browse')action(()=>browse(currentFolder));}
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;}
function bytes(n){return n<1048576?`${(n/1024).toFixed(1)} KiB`:`${(n/1048576).toFixed(2)} MiB`;}
function fileButton(item,directory=false){
  const b=node('button',undefined,'file');b.append(node('span',directory?'DIR':'ELF','glyph'));const label=node('span');label.append(node('strong',item.name),node('small',item.path));b.append(label,node('span',directory?'Open →':'Scan →','arrow'));b.onclick=()=>action(()=>directory?browse(item.path):scan(item.path));return b;
}
async function loadPayloads(){const p=await api('/api/payloads');$('payloads').replaceChildren();p.sort((a,b)=>a.name.localeCompare(b.name)).forEach(x=>$('payloads').append(fileButton(x)));if(!p.length)$('payloads').append(node('p','No Payload Manager files found. Use Browse files to select an ELF.','empty'));}
async function browse(path){const p=await api('/api/list?'+new URLSearchParams({path}));currentFolder=p.path;$('path').value=currentFolder;$('files').replaceChildren();p.entries.sort((a,b)=>(a.type==='directory'?0:1)-(b.type==='directory'?0:1)||a.name.localeCompare(b.name)).forEach(x=>$('files').append(fileButton(x,x.type==='directory')));if(!p.entries.length)$('files').append(node('p','This folder has no ELF files or subfolders.','empty'));}
async function scan(path){
  const s=await api('/api/scan',{path});selection=s;
  const titles={convertible:`Ready to make a ${s.target} copy`,compatible:`${s.target} SDK runtime recognised`,review:'This payload needs review',unsupported:'No supported conversion rule',unsupported_firmware:'Console firmware is not supported',invalid:'This file is not a supported ELF'};
  $('result-title').textContent=titles[s.status]||s.status;$('result-state').textContent=s.status.toUpperCase();$('result-reason').textContent=s.reason;$('result-file').textContent=s.path;$('result-rule').textContent=s.rule||'No verified match';$('result-size').textContent=bytes(s.size);$('result-hash').textContent=s.sha256;
  $('convert').textContent=`Create ${s.target||''} copy + backup`;$('convert').hidden=s.status!=='convertible';$('conversion-note').hidden=s.status!=='convertible';$('result').hidden=false;$('result').scrollIntoView({behavior:'smooth',block:'nearest'});
}
function downloadLink(job,file,label){const a=node('a',label,'link');a.href='/download?'+new URLSearchParams({id:job.id,file});a.setAttribute('download','');return a;}
function syncJobButtons(){document.querySelectorAll('button[data-permitted]').forEach(b=>b.disabled=b.dataset.permitted!=='yes');}
async function jobAction(job,kind){const result=await api('/api/'+kind,{id:job.id});notice(kind==='restore'?'Original restored and verified.':'Fixed copy installed at the selected path. Launch testing is still needed.');await loadJobs();if(selection&&selection.path===job.source)await scan(result.source);}
function jobCard(job){
  const card=node('article',undefined,'job');card.append(node('h3',job.source.split('/').pop()));
  const states={original:'Original unchanged · fixed copy available',converted:'Fixed copy installed · original backup retained',changed:'Source changed · automatic replacement blocked',missing:'Source unavailable · backup retained'};
  card.append(node('p',states[job.source_state]||job.source_state,'state'),node('p',`${job.target} only · Converted, not launch tested${job.target_matches_console?'':' · Different console firmware'}`),node('p',job.output,'mono'));
  const links=node('div',undefined,'row');links.append(downloadLink(job,'converted','Download fixed ELF'),downloadLink(job,'original','Download original'),downloadLink(job,'report','Report'));card.append(links);
  const controls=node('div',undefined,'row');
  for(const [kind,label,state] of [['replace','Replace selected file','original'],['restore','Restore original','converted']]){const b=node('button',label);const permitted=job.source_state===state&&(kind==='restore'||job.target_matches_console);b.dataset.permitted=permitted?'yes':'no';b.disabled=!permitted;b.onclick=()=>action(()=>jobAction(job,kind));controls.append(b);}card.append(controls);return card;
}
async function loadJobs(){const jobs=await api('/api/jobs');$('jobs').replaceChildren();jobs.forEach(j=>$('jobs').append(jobCard(j)));if(!jobs.length)$('jobs').append(node('p','Your verified backups and converted copies will appear here.','empty'));}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>tab(b.dataset.tab));
$('refresh').onclick=()=>action(loadPayloads);$('refresh-jobs').onclick=()=>action(loadJobs);
$('data-root').onclick=()=>action(()=>browse(baseFolder));$('mnt-root').onclick=()=>action(()=>browse('/mnt'));
$('up').onclick=()=>action(()=>browse(currentFolder.replace(/\/[^/]+\/?$/,'')||baseFolder));
$('path-form').onsubmit=e=>{e.preventDefault();const path=$('path').value.trim();action(()=>/\.elf$/i.test(path)?scan(path):browse(path));};
$('convert').onclick=()=>action(async()=>{if(!selection)return;const job=await api('/api/convert',{path:selection.path,sha256:selection.sha256});notice('Fixed copy and original backup saved and verified. The selected file is unchanged.');document.querySelectorAll('.view').forEach(v=>v.hidden=v.id!=='view-backups');document.querySelectorAll('.tab').forEach(b=>{const on=b.dataset.tab==='backups';b.classList.toggle('active',on);b.setAttribute('aria-selected',String(on));});await loadJobs();$('jobs').scrollIntoView({behavior:'smooth',block:'nearest'});});
action(async()=>{const status=await api('/api/status');baseFolder=status.browse_root;currentFolder=baseFolder;$('version').textContent=status.version;$('connection').textContent=`Connected · ${status.firmware} · ${status.target?`Automatic target ${status.target}`:'Conversion unavailable for this firmware'}`;$('target-badge').textContent=status.target?`TARGET ${status.target} · AUTO`:'UNSUPPORTED FIRMWARE';if(!status.target)notice('This firmware has no supported conversion target. You can inspect files and restore existing backups.',true);$('path').value=currentFolder;await loadPayloads();});
