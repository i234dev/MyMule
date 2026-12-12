package review

const page = `<!doctype html><html lang="es"><meta charset="utf-8"><title>MyMule · ed3k</title>
<h1>MyMule · Pruebas privadas de ed3k</h1>
<p>Solo para revisión local. Mantén esta pestaña abierta mientras descargas.</p>
<form><p><label>Clave de revisión <input type="password" id="token" required autocomplete="off"></label></p>
<p><label>Enlace ed3k de archivo<br><input id="file" size="80" required></label></p>
<label>Enlaces de nodo, uno por línea. Déjalo vacío para usar Kad.<br><textarea id="sources" rows="5" cols="80"></textarea></label>
<p><label><input id="hybrid" type="checkbox"> Aprovechar bloques verificados de MyMule mediante la API local</label></p>
<button>Descargar o reanudar</button> <button type="button" id="stop" disabled>Interrumpir</button></form>
<pre role="status"></pre><script src="/app.js"></script></html>`
const script = `const el=s=>document.querySelector(s), stopButton=el('#stop'), statusBox=el('pre');
el('form').onsubmit=async e=>{
 e.preventDefault();
 const button=e.target.querySelector('button'), controller=new AbortController();
 button.disabled=true;stopButton.disabled=false;stopButton.onclick=()=>controller.abort();
 statusBox.textContent='Descargando y verificando los bloques…';
 try{
 const res=await fetch('/api/downloads',{method:'POST',signal:controller.signal,headers:{'Authorization':'Bearer '+el('#token').value,'Content-Type':'application/json'},body:JSON.stringify({file:el('#file').value.trim(),sources:el('#sources').value.split(/\s+/).filter(Boolean),hybrid:el('#hybrid').checked})});
 if(res.status===401)throw Error('Clave incorrecta');
 const data=await res.json();
 statusBox.textContent=res.ok?'Archivo verificado y guardado como '+data.path+(data.aliasMismatch?'\nEl alias eD2K indicado no coincide.':''):data.error;
 }catch(err){statusBox.textContent=err.name==='AbortError'?'Interrumpida. Puedes reanudar la descarga.':err.message}
 finally{button.disabled=false;stopButton.disabled=true}
};`
