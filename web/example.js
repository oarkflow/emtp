import {EMTPClient, utf8} from './client.js';
import {loadMLKEM768} from './pq.js';
import {openDownload} from './download.js';
import {uploadStream, uploadStatus, abortUpload} from './upload.js';

const client=new EMTPClient(), $=id=>document.getElementById(id), output=$('output');
let busy=false;
async function run(fn){if(busy)return;busy=true;try{output.textContent=await fn()}catch(e){output.textContent='Error: '+e.message}finally{busy=false}}
function connected(value){for(const id of ['echo','upload','status','download','abort'])$(id).disabled=!value;$('close').disabled=!value;$('connect').disabled=value}

$('connect').onclick=()=>run(async()=>{
 const secret=$('secret').value;$('secret').value='';
 await client.connect({credentialID:$('credential').value,secret,pqProvider:await loadMLKEM768()});
 connected(true);return 'Connected with the required hybrid suite.';
});
$('close').onclick=()=>run(async()=>{await client.close();connected(false);return 'Disconnected.'});
$('echo').onclick=()=>run(async()=>{const r=await client.request('echo',utf8.encode($('message').value));return `${r.status}: ${utf8.decode(r.body)}`});
$('upload').onclick=()=>run(async()=>{
 const file=$('file').files[0];if(!file)throw Error('Choose a file first');
 const result=await uploadStream(client,'demo-files',file.stream(),{size:file.size});
 $('upload-id').value=result.id;return `Uploaded ${result.size} bytes. File ID: ${result.id}`;
});
$('status').onclick=()=>run(async()=>{const v=await uploadStatus(client,$('upload-id').value);return `Upload ${v.id}: ${v.offset}/${v.size} bytes staged.`});
$('abort').onclick=()=>run(async()=>{await abortUpload(client,$('upload-id').value);return 'Staged upload aborted.'});
$('download').onclick=()=>run(async()=>{
 const id=$('upload-id').value,{size,stream}=await openDownload(client,id),parts=[];
 if(size>64*1024*1024)throw Error('Local demo Blob download is limited to 64 MiB');
 const reader=stream.getReader();try{while(true){const x=await reader.read();if(x.done)break;parts.push(x.value)}}finally{reader.releaseLock()}
 const url=URL.createObjectURL(new Blob(parts,{type:'application/octet-stream'})),a=document.createElement('a');a.href=url;a.download=id;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 return `Downloaded ${size} bytes.`;
});
