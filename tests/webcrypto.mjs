// Real Node WebCrypto + HTTPS integration using the exact browser module.
// Browser cookie enforcement is NOT emulated as a security claim.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const origin=process.env.EMTP_ORIGIN, secret=process.env.EMTP_TEST_PEER_SECRET||process.env.EMTP_PSK||'', credentialID=process.env.EMTP_CREDENTIAL_ID||'';
Object.defineProperty(globalThis,'location',{value:new URL(origin)});
Object.defineProperty(globalThis,'isSecureContext',{value:true});
const locks=new Set();Object.defineProperty(globalThis,'navigator',{value:{locks:{async request(name,options,fn){if(locks.has(name))return fn(null);locks.add(name);try{return await fn({name})}finally{locks.delete(name)}}}}});
let cookie='',lastPacket;
const nativeFetch=globalThis.fetch;
globalThis.fetch=async (url,opts)=>{const headers=new Headers(opts.headers);headers.set('Origin',origin);if(process.env.EMTP_SPOOF_PROXY_HEADERS){headers.set('X-Forwarded-Proto','http');headers.set('X-EMTP-Proxy-Token','forged');headers.set('X-EMTP-Client-IP','not-an-ip');headers.set('Forwarded','proto=http;host=evil.test');}if(cookie)headers.set('Cookie',cookie);const res=await nativeFetch(new URL(url,origin),{...opts,headers});const set=res.headers.get('set-cookie');if(set){assert.match(set,/HttpOnly/i);assert.match(set,/Secure/i);assert.match(set,/SameSite=Strict/i);cookie=set.split(';')[0];if(cookie.endsWith('='))cookie=''}if(url==='/emtp/record')lastPacket=opts.body;return res};
const src=await readFile(new URL('../web/client.js',import.meta.url),'utf8');
const {EMTPClient,utf8,newOperationID}=await import('data:text/javascript;base64,'+Buffer.from(src).toString('base64'));
// Independent OpenSSL FIPS-203 implementation is test-only, never a production dependency.
let pqProvider=process.env.EMTP_TEST_PQ?()=>{const dir=mkdtempSync(join(tmpdir(),'emtp-mlkem-'));const priv=join(dir,'priv.pem');try{execFileSync('openssl',['genpkey','-algorithm','ML-KEM-768','-out',priv]);const der=execFileSync('openssl',['pkey','-in',priv,'-pubout','-outform','DER']);if(der.length!==1206)throw Error('unexpected ML-KEM SPKI');return {publicKey:new Uint8Array(der.subarray(22)),decapsulate(ct){const f=join(dir,'ct'),ss=join(dir,'ss');writeFileSync(f,ct);execFileSync('openssl',['pkeyutl','-decap','-inkey',priv,'-in',f,'-secret',ss]);return new Uint8Array(readFileSync(ss))},destroy(){rmSync(dir,{recursive:true,force:true})}}}catch(e){rmSync(dir,{recursive:true,force:true});throw e}}:null;
if(process.env.EMTP_TEST_WASM){
 // Execute the exact Go WASM binary in Node, independent of browser policy.
 // This checks the WASM provider ABI and Go/JS protocol, not browser CSP/cookies.
 await import(new URL('../web/wasm_exec.js',import.meta.url));
 const go=new globalThis.Go();
 const mod=await WebAssembly.instantiate(await readFile(new URL('../web/mlkem.wasm',import.meta.url)),go.importObject);
 void go.run(mod.instance).catch(e=>{console.error(e);process.exitCode=1});
 assert.equal(typeof globalThis.EMTPCreateMLKEM768,'function');
 pqProvider=()=>{const k=globalThis.EMTPCreateMLKEM768();assert(k);return k};
}
const c=new EMTPClient();await c.connect({secret,credentialID,allowClassical:!secret,pqProvider});assert(c.connected);const other=new EMTPClient();await assert.rejects(other.connect({secret,credentialID,allowClassical:!secret}),/another tab/);assert(cookie.startsWith('__Host-emtp='));
for(const msg of ['Hello EMTP','नमस्ते नेपाल','second record']){const op=process.env.EMTP_TEST_OPERATION?{operationID:newOperationID()}:{};const r=await c.request('echo',utf8.encode(msg),op);assert.equal(r.status,200);assert.equal(utf8.decode(r.body),msg)}
if(process.env.EMTP_TEST_OPERATION){const op={operationID:newOperationID()};const a=await c.request('echo',utf8.encode('once'),op);assert.equal(a.status,200);const b=await c.request('echo',utf8.encode('once'),op);assert.equal(b.status,200);const d=await c.request('echo',utf8.encode('changed'),op);assert.equal(d.status,409)}
const replay=await nativeFetch(origin+'/emtp/record',{method:'POST',headers:{Origin:origin,Cookie:cookie,'Content-Type':'application/json'},body:lastPacket});assert.equal(replay.status,409);
await c.close();assert(!c.connected);assert.equal(cookie,'');if(secret){await assert.rejects(c.connect({credentialID,pqProvider,secret:'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}),/EMTP rejected: 401/);assert(!c.connected)}
console.log('PASS WebCrypto/HTTPS '+(process.env.EMTP_TEST_WASM?'ML-KEM Go WASM hybrid':pqProvider?'ML-KEM OpenSSL hybrid':secret?'PSK':'classical')+' handshake, records, replay, close, cookie attributes'+(secret?', wrong PSK':''));
