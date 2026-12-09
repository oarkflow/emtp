// Bounded sequential upload over the existing receipt-bound EMTP record API.
const enc = new TextEncoder(), dec = new TextDecoder('utf-8', {fatal:true});
const validID = x => typeof x === 'string' && x !== '.' && x !== '..' && /^[A-Za-z0-9_.-]{1,128}$/.test(x);
export const MAX_UPLOAD_CHUNK = 256 * 1024;
export const MAX_UPLOAD_SIZE = 2 ** 40;

function parseInfo(bytes) {
 const x=JSON.parse(dec.decode(bytes));
 if(!x || !validID(x.id) || !Number.isSafeInteger(x.size) || x.size<0 || x.size>MAX_UPLOAD_SIZE || !Number.isSafeInteger(x.offset) || x.offset<0 || x.offset>x.size || !Number.isSafeInteger(x.chunk_size) || x.chunk_size<1 || x.chunk_size>MAX_UPLOAD_CHUNK) throw Error('Invalid upload metadata');
 return Object.freeze({id:x.id,size:x.size,offset:x.offset,chunkSize:x.chunk_size});
}

function connected(client, sid, signal) {
 if(signal?.aborted) throw signal.reason ?? new DOMException('Aborted','AbortError');
 if(client.sessionID!==sid) throw Error('EMTP upload session changed');
}

function base64url(bytes) {
 let binary='';
 for(let i=0;i<bytes.length;i+=0x8000) binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
 return btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}

async function request(client, sid, route, fields, signal) {
 connected(client,sid,signal);
 const r=await client.request(route,enc.encode(JSON.stringify(fields)));
 connected(client,sid,signal);
 if(r.status!==200 || !(r.body instanceof Uint8Array)) throw Error(`EMTP upload rejected on ${route}: ${r.status}`);
 return r.body;
}

// Uploads exactly size bytes from a ReadableStream using one bounded request
// at a time. On disconnect the application can query status with uploadStatus
// and resume from offset using a stream positioned at that byte. It never
// silently retries an uncertain record or commits a partial upload.
export async function uploadStream(client, resource, source, {size,signal,uploadID}={}) {
 if(!validID(resource) || !Number.isSafeInteger(size) || size<0 || size>MAX_UPLOAD_SIZE || !(source instanceof ReadableStream) || (uploadID!==undefined && !validID(uploadID))) throw Error('Invalid upload parameters');
 const sid=client.sessionID;
 if(!sid) throw Error('Connected EMTP session required');
 let info;
 if(uploadID===undefined) info=parseInfo(await request(client,sid,'emtp.upload.begin',[resource,size],signal));
 else info=await uploadStatus(client,uploadID,{signal});
 if(info.size!==size || info.offset>size || (uploadID!==undefined && info.id!==uploadID)) throw Error('Upload does not match source size');
 let offset=info.offset;
 const reader=source.getReader();
 let pending=[], pendingBytes=0, done=false;
 const pullBytes=async limit=>{
  while(pendingBytes<limit && !done){
   const x=await reader.read();
   if(x.done){done=true;break;}
   if(!(x.value instanceof Uint8Array)) throw Error('Upload stream must yield Uint8Array chunks');
   if(x.value.length){pending.push(x.value);pendingBytes+=x.value.length;}
  }
  const n=Math.min(limit,pendingBytes), out=new Uint8Array(n); let at=0;
  while(at<n){const first=pending[0], take=Math.min(first.length,n-at);out.set(first.subarray(0,take),at);at+=take;pendingBytes-=take;if(take===first.length)pending.shift();else pending[0]=first.subarray(take);}
  return out;
 };
 while(offset<size){
  connected(client,sid,signal);
  const bytes=await pullBytes(Math.min(info.chunkSize,size-offset));
  if(!bytes.length) throw Error('Upload stream ended before declared size');
  const body=await request(client,sid,'emtp.upload.chunk',[info.id,offset,base64url(bytes)],signal);
  info=parseInfo(body); offset+=bytes.length;
  if((uploadID!==undefined && info.id!==uploadID) || info.offset!==offset || info.size!==size) throw Error('Invalid upload progress');
 }
 const extra=await pullBytes(1);
 if(extra.length || !done) throw Error('Upload stream exceeds declared size');
 await request(client,sid,'emtp.upload.commit',[info.id],signal);
 return Object.freeze({id:info.id,size,offset});
}

export async function uploadStatus(client, id, {signal}={}) {
 if(!validID(id)) throw Error('Invalid upload ID');
 const sid=client.sessionID;
 if(!sid) throw Error('Connected EMTP session required');
 return parseInfo(await request(client,sid,'emtp.upload.status',[id],signal));
}

export async function abortUpload(client,id,{signal}={}) {
 if(!validID(id)) throw Error('Invalid upload ID');
 const sid=client.sessionID;
 if(!sid) throw Error('Connected EMTP session required');
 await request(client,sid,'emtp.upload.abort',[id],signal);
}
