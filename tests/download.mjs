import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const src=await readFile(new URL('../web/download.js',import.meta.url),'utf8');
const {openDownload}=await import('data:text/javascript;base64,'+Buffer.from(src).toString('base64'));
const enc=new TextEncoder(),dec=new TextDecoder();
const data=enc.encode('0123456789');
function mock(){return {sessionID:'one',calls:[],async request(route,body){const args=JSON.parse(dec.decode(body));this.calls.push([route,args]);if(route==='emtp.download.meta')return {status:200,body:enc.encode(JSON.stringify({revision:'v1',size:data.length}))};assert.equal(args[0],'asset');assert.equal(args[1],'v1');return {status:200,body:data.slice(args[2],args[2]+args[3])}}}}
let c=mock(),f=await openDownload(c,'asset',{chunkSize:3});assert.equal(c.calls.length,1);const out=[];for await(const part of f.stream)out.push(...part);assert.equal(dec.decode(Uint8Array.from(out)),'0123456789');assert.deepEqual(c.calls.slice(1).map(x=>x[1].slice(2)),[[0,3],[3,3],[6,3],[9,1]]);
c=mock();f=await openDownload(c,'asset',{chunkSize:2});let r=f.stream.getReader();assert.equal((await r.read()).value.length,2);await r.cancel();assert.equal(c.calls.length,2);
c=mock();f=await openDownload(c,'asset');c.sessionID='two';await assert.rejects(f.stream.getReader().read(),/session changed/);assert.equal(c.calls.length,1);
c=mock();const req=c.request.bind(c);c.request=async (...a)=>a[0]==='emtp.download.chunk'?{status:200,body:new Uint8Array(1)}:req(...a);f=await openDownload(c,'asset');await assert.rejects(f.stream.getReader().read(),/chunk length/);
c=mock();const req2=c.request.bind(c);c.request=async (...a)=>a[0]==='emtp.download.chunk'?{status:409,body:new Uint8Array()}:req2(...a);f=await openDownload(c,'asset');await assert.rejects(f.stream.getReader().read(),/409/);
c=mock();const controller=new AbortController();f=await openDownload(c,'asset',{signal:controller.signal});controller.abort();await assert.rejects(f.stream.getReader().read(),/abort/i);assert.equal(c.calls.length,1);
c=mock();await assert.rejects(openDownload(c,'../secret'),/parameters/);await assert.rejects(openDownload(c,'asset',{chunkSize:0}),/parameters/);assert.equal(c.calls.length,0);
c=mock();c.request=async()=>({status:200,body:enc.encode('{"revision":"v1","size":0}')});f=await openDownload(c,'asset');assert.equal((await f.stream.getReader().read()).done,true);
console.log('PASS download SDK: segmentation, backpressure, cancellation, session binding, short chunk, revision conflict, abort, validation, empty resource');
