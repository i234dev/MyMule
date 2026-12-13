package review

const page = `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MyMule · ed3k</title><link rel="stylesheet" href="/app.css">
<main><header>MyMule <span>ed3k · Prueba privada</span></header>
<h1>Buscar y descargar</h1>
<label>Clave de revisión <input type="password" id="token" required autocomplete="off"></label>
<form id="search"><label>Buscar por nombre<input id="query" required maxlength="255" placeholder="Palabras del nombre"></label>
<button>Buscar</button></form>
<div id="hits" aria-live="polite"></div>
<form id="download"><label>Enlace ed3k de archivo<input id="file" placeholder="ed3k:file?b3=…" required></label>
<label>Nodos de origen opcionales<textarea id="sources" rows="2" placeholder="Un enlace por línea. En blanco para buscar fuentes."></textarea></label>
<label><input id="hybrid" type="checkbox"> Aprovechar bloques verificados de MyMule mediante la API local</label>
<button>Añadir a la cola</button></form>
<h2>Descargas</h2><p>Mantén esta pestaña abierta. Puedes reanudar los archivos parciales con su enlace.</p>
<div id="jobs" aria-live="polite"></div></main><script src="/app.js"></script></html>`

const styles = `*{box-sizing:border-box}body{margin:0;background:#f2f6f7;color:#12333c;font:16px/1.5 system-ui}main{max-width:760px;margin:auto;padding:24px}header{font-weight:bold;font-size:20px}span{font-size:14px;color:#116a61;margin-left:10px}label{display:block;margin:10px 0}form,article{background:white;border:1px solid #d5e0e1;border-radius:12px;padding:16px;margin:12px 0;overflow-wrap:anywhere}input:not([type=checkbox]),textarea{width:100%;display:block;border:1px solid #839ca2;border-radius:5px;padding:9px;font:inherit}button{font:inherit;cursor:pointer;background:#09605c;border:none;color:white;border-radius:6px;padding:8px 14px;margin:5px 5px 0 0}button:disabled{opacity:.55}p{margin:4px 0}#search{display:flex;align-items:end;gap:12px}#search label{flex:1;margin:0}#hits{max-height:320px;overflow:auto}h2{margin-bottom:4px}`

const script = `const el=s=>document.querySelector(s), headers=()=>({'Authorization':'Bearer '+el('#token').value,'Content-Type':'application/json'});
function item(parent,text){
 const row=document.createElement('article'),p=document.createElement('p'),btn=document.createElement('button');
 p.textContent=text;row.append(p,btn);parent.append(row);return {p,btn};
}
el('#search').onsubmit=async e=>{
 e.preventDefault();
 const hits=el('#hits'),button=el('#search button');
 button.disabled=true;hits.textContent='Buscando…';
 try{
 const res=await fetch('/api/search?q='+encodeURIComponent(el('#query').value),{headers:headers()});
 if(!res.ok)throw Error(res.status===401?'Clave incorrecta':'Comprueba las palabras y la conexión al índice.');
 const data=await res.json();
 hits.textContent=data.length?'Resultados con firma verificada. El contenido se comprueba al descargar.':'Sin resultados';
 for(const f of data){
  const {btn}=item(hits,f.name+' · '+f.size.toLocaleString('es')+' bytes');
  btn.textContent='Seleccionar';btn.onclick=()=>{el('#file').value=f.file;el('#sources').value='';el('#file').focus()};
 }
 }catch(err){hits.textContent=err.message}finally{button.disabled=false}
};
const queue=[];
let current=null;
async function next(){
 if(current||!queue.length)return;
 const job=current=queue.shift(), {p,btn,request}=job,controller=new AbortController();
 p.textContent='Descargando y verificando '+request.file;
 btn.textContent='Interrumpir';btn.onclick=()=>controller.abort();
 try{
 const res=await fetch('/api/downloads',{method:'POST',signal:controller.signal,headers:headers(),body:JSON.stringify(request)});
 if(res.status===401)throw Error('Clave incorrecta');
 const data=await res.json();
 if(!res.ok)throw Error(data.error);
 p.textContent='Verificado y guardado como '+data.path+(data.aliasMismatch?' · El alias eD2K indicado no coincide.':'');
 btn.remove();
 }catch(err){
 p.textContent=(err.name==='AbortError'?'Interrumpida':err.message)+' · '+request.file;
 btn.textContent='Reanudar';btn.onclick=()=>enqueue(job);
 }finally{current=null;next()}
}
function enqueue(job){
 queue.push(job);job.p.textContent='En cola · '+job.request.file;
 job.btn.textContent='Quitar';job.btn.onclick=()=>{queue.splice(queue.indexOf(job),1);job.p.parentNode.remove()};
 next();
}
el('#download').onsubmit=e=>{
 e.preventDefault();
 const request={file:el('#file').value.trim(),sources:el('#sources').value.split(/\s+/).filter(Boolean),hybrid:el('#hybrid').checked};
 enqueue({...item(el('#jobs'),''),request});
};`
