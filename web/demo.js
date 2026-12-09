import {EMTPClient,utf8} from './client.js';
import {loadMLKEM768} from './pq.js';
const client=new EMTPClient(),$=id=>document.getElementById(id);const out=$('output');const buttons=['connect','send','close'].map($);let running=false;
async function run(fn){if(running)return;running=true;buttons.forEach(x=>x.disabled=true);try{out.textContent=await fn()}catch(e){out.textContent='Error: '+e.message}finally{running=false;buttons.forEach(x=>x.disabled=false)}}
$('connect').onclick=()=>run(async()=>{const secret=$('secret').value;$('secret').value='';await client.connect({secret,credentialID:$('credential').value,allowClassical:$('classical').checked,pqProvider:$('pq').checked?await loadMLKEM768():null});return 'Connected'});
$('send').onclick=()=>run(async()=>{const r=await client.request('echo',utf8.encode($('message').value));return `${r.status}: ${utf8.decode(r.body)}`});
$('close').onclick=()=>run(async()=>{await client.close();return 'Disconnected'});
