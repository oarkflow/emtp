// Bounded live HTTPS load using the exact SDK in isolated Node workers.
// Cookie jars and Web Locks are simulated; this is not a browser benchmark.
import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {readFile} from 'node:fs/promises';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
const origin=process.env.EMTP_ORIGIN;
if(isMainThread){
 const clients=Number(process.env.EMTP_LOAD_CLIENTS||8),records=Number(process.env.EMTP_LOAD_RECORDS||200);
 if(!Number.isInteger(clients)||clients<1||clients>12||!Number.isInteger(records)||records<1||records>800)throw Error('bounded load parameters');
 const start=performance.now();const batches=await Promise.all(Array.from({length:clients},(_,id)=>new Promise((resolve,reject)=>{const w=new Worker(new URL(import.meta.url),{workerData:{id,records}});w.once('message',resolve);w.once('error',reject);w.once('exit',code=>{if(code!==0)reject(Error('worker exit '+code))})})));const seconds=(performance.now()-start)/1000;
 const lat=batches.flat().sort((a,b)=>a-b);const p=q=>lat[Math.min(lat.length-1,Math.ceil(q*lat.length)-1)].toFixed(2);
 console.log(JSON.stringify({clients,records:lat.length,seconds:+seconds.toFixed(2),recordsPerSecond:+(lat.length/seconds).toFixed(2),p50ms:+p(.5),p95ms:+p(.95),p99ms:+p(.99),errors:0}));
}else{
 Object.defineProperty(globalThis,'location',{value:new URL(origin)});Object.defineProperty(globalThis,'isSecureContext',{value:true});const held=new Set();Object.defineProperty(globalThis,'navigator',{value:{locks:{async request(name,opts,fn){if(held.has(name))return fn(null);held.add(name);try{return await fn({name})}finally{held.delete(name)}}}}});
 let cookie='';const fetchNative=globalThis.fetch;globalThis.fetch=async(url,opts)=>{const headers=new Headers(opts.headers);headers.set('Origin',origin);if(cookie)headers.set('Cookie',cookie);const res=await fetchNative(new URL(url,origin),{...opts,headers});const set=res.headers.get('set-cookie');if(set)cookie=set.split(';')[0];return res};
 const src=await readFile(new URL('../web/client.js',import.meta.url),'utf8');const {EMTPClient}=await import('data:text/javascript;base64,'+Buffer.from(src).toString('base64'));const c=new EMTPClient();await c.connect({credentialID:process.env.EMTP_CREDENTIAL_ID,secret:process.env.EMTP_TEST_PEER_SECRET});const lat=[];
 for(let i=0;i<workerData.records;i++){const body=new Uint8Array(i%4===0?16384:1024);new DataView(body.buffer).setUint32(0,i);new DataView(body.buffer).setUint32(4,workerData.id);const start=performance.now();const r=await c.request('echo',body);lat.push(performance.now()-start);assert.equal(r.status,200);assert.deepEqual(r.body,body)}await c.close();parentPort.postMessage(lat);
}
