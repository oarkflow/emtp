// Load a same-origin, version-matched Go WASM runtime and ML-KEM module.
// Requires `make pq-assets` before building the server. Never falls back.
let ready;
export async function loadMLKEM768(){
 ready??=(async()=>{
   await import('/wasm_exec.js');
   if(typeof globalThis.Go!=='function')throw Error('ML-KEM runtime unavailable');
   const go=new globalThis.Go();
   const r=await fetch('/mlkem.wasm',{credentials:'same-origin',cache:'no-store',redirect:'error'});
   if(!r.ok)throw Error('ML-KEM WASM unavailable');
   const mod=await WebAssembly.instantiateStreaming(r,go.importObject);
   // Go's run executes synchronously until the first scheduling point.
   void go.run(mod.instance).catch(()=>{});
   if(typeof globalThis.EMTPCreateMLKEM768!=='function')throw Error('ML-KEM initialization failed');
   return ()=>{const k=globalThis.EMTPCreateMLKEM768();if(!k)throw Error('ML-KEM key generation failed');return k};
 })();
 return ready;
}
