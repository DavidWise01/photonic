'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'si003-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let t=0;t<16;t++){const root=path.join(base,String(t)),d=path.join(root,'requests');fs.mkdirSync(d,{recursive:true});
const run=(...a)=>spawnSync(bin,[root,...a.map(String)],{encoding:'utf8'});const snapshot=()=>fs.readdirSync(d).sort().map(n=>fs.readFileSync(path.join(d,n),'hex')).join('|');let n=0,head='0'.repeat(64);const receipts=[];
function record(id,line){n++;const body=id+'\n'+n+' '+line+'\n',next=crypto.createHash('sha256').update('PHOTON16-SI003-V1\0'+head+body).digest('hex');eq(fs.readFileSync(path.join(d,'req-'+String(n).padStart(20,'0')),'utf8'),head+' '+next+'\n'+body);head=next;}
function deny(...a){const before=snapshot();eq(run(...a).status,1);eq(snapshot(),before);}
for(let e=1;e<=4;e++){let id='epoch'+e,b=[256,3840,13312][(t+e)%3],r=run('A',id,0,b,e);eq(r.status,0);record(id,'A '+e+' 1 0 1 '+b);const receipt='ISSUED '+id+' '+e+' 1 0 1 '+n+' '+head;eq(r.stdout.split('\n')[0],receipt);receipts.push([id,b,e,receipt]);deny('A','skip',1,256,e+1);deny('R',id);
for(const k of ['C','O','R']){eq(run(k,id).status,0);record(id,k+' '+e+' 1 0 1 0');}
eq(run().stdout.trim(),'STATE '+n+' '+e+' 0 0 '+head+' AUTHORITY_HOLD');
for(const [old,bytes,epoch,original] of receipts){const before=snapshot();eq(run('A',old,0,bytes,epoch).stdout.split('\n')[0],original.replace('ISSUED','REPLAY'));eq(snapshot(),before);}
deny('A',id,0,b,e+1);deny('R',id);
}
deny('A','backward',0,256,3);deny('A','jump',0,256,6);
const f=path.join(d,'req-00000000000000000001'),old=fs.readFileSync(f);fs.writeFileSync(f,old.toString().replace('epoch1','altered'));eq(run().status,1);fs.writeFileSync(f,old);eq(run().status,0);
}console.log(JSON.stringify({histories:16,epochsPerHistory:4,checks,scope:'sequential epochs; simulated lifecycle; original admission receipt across worker reuse; local cooperative custody; no physical reclamation',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
