// Compare the actual browser framing/HMAC functions to fixed vectors generated
// independently by Python hashlib/hmac. Not a standardized ML-KEM KAT.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const src=await readFile(new URL('../web/client.js',import.meta.url),'utf8');
const {frame,mac,expand,advance}=await import('data:text/javascript;base64,'+Buffer.from(src+'\nexport {frame,mac,expand,advance};').toString('base64'));
const v=JSON.parse(await readFile(new URL('./combiner-vector.json',import.meta.url),'utf8'));
const b=x=>new Uint8Array(Buffer.from(v[x],'hex'));
const eq=(actual,key)=>assert.equal(Buffer.from(actual).toString('hex'),v[key]);
const p=await mac(b('transcript'),frame(b('ecdh'),b('kem'),b('psk')));
const c=await expand(p,'EMTP/1 client chain');eq(c,'client');eq(await expand(p,'EMTP/1 server chain'),'server');const q=await expand(p,'EMTP/1 confirmation');eq(q,'confirm');eq(await mac(q,frame('EMTP/1 server proof',b('transcript'))),'serverProof');eq(await mac(q,frame('EMTP/1 client proof',b('transcript'))),'clientProof');eq(await advance(c,7,new TextEncoder().encode('fixture-request'),new TextEncoder().encode('fixture-response')),'receipt');
for(const key of ['ecdh','kem','psk','transcript']){const a={ecdh:b('ecdh'),kem:b('kem'),psk:b('psk'),transcript:b('transcript')};a[key][0]^=1;const changed=await mac(a.transcript,frame(a.ecdh,a.kem,a.psk));assert.notDeepEqual(changed,p);}
console.log('PASS independent browser combiner vectors: directional chains, confirmation proofs, receipt transition and input binding');
