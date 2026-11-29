'use strict';
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),os=require('node:os'),path=require('node:path');
(async()=>{const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2]));const w=instance.exports,bin=path.resolve(process.argv[3]),base=fs.mkdtempSync(path.join(os.tmpdir(),'si006-'));let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
const hash=b=>crypto.createHash('sha256').update(b).digest('hex'),write=b=>new Uint8Array(w.memory.buffer,w.tx_input(),b.length).set(b),read=f=>Buffer.from(Array.from({length:32},(_,i)=>f(i))).toString('hex');
try{eq(typeof w.tx_digest,'undefined');eq(typeof w.tx_message,'undefined');
for(let n=0;n<=256;n++){const b=Buffer.from(Array.from({length:n},(_,i)=>(i*37+n*11)&255));write(b);eq(w.tx_hash_input(n),1);eq(read(w.tx_hash_byte),hash(b));}
eq(w.tx_hash_input(257),0);
for(let t=0;t<16;t++){w.tx_reset();const root=path.join(base,String(t));fs.mkdirSync(path.join(root,'transactions'),{recursive:true});let n=0,head='0'.repeat(64);
for(let e=1;e<=4;e++)for(const k of ['A','C','O','R']){n++;const line=n+' '+k+' '+e+' 1 0 1 '+(k==='A'?[256,3840,13312][(t+e)%3]:0)+'\n';const b=Buffer.from(line),msg=Buffer.from('PHOTON16-TX001-V1\0'+head+line);write(b);eq(w.tx_prepare(b.length),msg.length);eq(w.tx_metric(0),BigInt(n-1));write(Buffer.alloc(b.length,255));eq(w.tx_commit(),1);head=hash(msg);eq(read(w.tx_head_byte),head);const r=spawnSync(bin,[root,'append'],{input:line,encoding:'utf8'});eq(r.status,0);eq(r.stdout.trim(),[0,1,2,3].map(i=>String(w.tx_metric(i))).join(' ')+' '+head+' AUTHORITY_HOLD');eq(w.tx_commit(),0);write(b);eq(w.tx_prepare(b.length),0);eq(w.tx_commit(),0);eq(read(w.tx_head_byte),head);}
}
console.log(JSON.stringify({histories:16,transitions:256,hashVectors:257,checks,scope:'internal SHA-256 in compiled WASM vs native journal and Node reference; input mutation after prepare; no host digest export; no WASM persistence or hostile host isolation',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}})().catch(e=>{console.error(e);process.exitCode=1});
