// Bounded pull-based downloads over the EMTP receipt-bound record transport.
// No automatic retries or reconnection. The application owns resource policy.
const encode = new TextEncoder(), decode = new TextDecoder('utf-8', {fatal:true});
const validID = x => typeof x === 'string' && x !== '.' && x !== '..' && /^[A-Za-z0-9_.-]{1,128}$/.test(x);
export const MAX_DOWNLOAD_CHUNK = 256 * 1024;
export const MAX_DOWNLOAD_SIZE = 2 ** 40;
export async function openDownload(client, resource, {chunkSize=MAX_DOWNLOAD_CHUNK,signal}={}) {
 if (!validID(resource) || !Number.isSafeInteger(chunkSize) || chunkSize<1 || chunkSize>MAX_DOWNLOAD_CHUNK) throw Error('Invalid download parameters');
 const session = client.sessionID;
 if (!session) throw Error('Connected EMTP session required');
 const check = () => { if (signal?.aborted) throw signal.reason ?? new DOMException('Aborted','AbortError'); if (client.sessionID!==session) throw Error('EMTP download session changed'); };
 const ask = async (route, fields) => { check(); const result=await client.request(route,encode.encode(JSON.stringify(fields)));check();if(result.status!==200 || !(result.body instanceof Uint8Array))throw Error('EMTP download rejected: '+result.status);return result.body; };
 const meta = JSON.parse(decode.decode(await ask('emtp.download.meta',[resource])));
 if (!meta || !validID(meta.revision) || !Number.isSafeInteger(meta.size) || meta.size<0 || meta.size>MAX_DOWNLOAD_SIZE || Object.keys(meta).length!==2) throw Error('Invalid download metadata');
 let offset=0, stopped=false;
 const stream = new ReadableStream({
  async pull(controller) {
   if(stopped)return;
   check();
   if(offset===meta.size){stopped=true;controller.close();return;}
   const length=Math.min(chunkSize,meta.size-offset);
   const body=await ask('emtp.download.chunk',[resource,meta.revision,offset,length]);
   if(stopped)return;
   if(body.length!==length)throw Error('Invalid download chunk length');
   offset+=length;controller.enqueue(body);
   if(offset===meta.size){stopped=true;controller.close();}
  },
  cancel(){stopped=true;}
 },{highWaterMark:0});
 return Object.freeze({revision:meta.revision,size:meta.size,stream});
}
