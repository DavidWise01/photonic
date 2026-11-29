'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'tx002-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let i=0;i<32;i++){const root=path.join(base,String(i));fs.mkdirSync(root);const d=path.join(root,'transactions');fs.mkdirSync(d);
const run=s=>spawnSync(bin,[root],{input:s,encoding:'utf8'}),snapshot=()=>fs.readdirSync(d).sort().map(n=>fs.readFileSync(path.join(d,n),'utf8')).join('');
const admit=(w,b,id)=>{const r=run('A '+w+' '+b+'\n');eq(r.status,0);eq(r.stdout.split('\n')[0],'ISSUED '+id)};
const deny=s=>{const before=snapshot(),r=run(s+'\n');eq(r.status,1);eq(snapshot(),before);};
admit(0,13312,'1 1 0 1');deny('A 0 256');admit(1,3840,'1 2 1 1');deny('A 2 3840');admit(2,256,'1 3 2 1');deny('A 3 256');deny('A 2 1');deny('R 1 1 0 1');
eq(run('').stdout.split(' ').slice(0,5).join(' '),'STATE 3 17408 3 0');
for(const [a,w] of [[1,0],[2,1],[3,2]]){eq(run(['C','O','R'].map(k=>k+' 1 '+a+' '+w+' 1').join('\n')+'\n').status,0);}
admit(0,256,'1 4 0 2');deny('C 1 1 0 1');eq(run('').stdout.split(' ').slice(0,5).join(' '),'STATE 13 256 4 3');
}console.log(JSON.stringify({histories:32,checks,scope:'logical admission; single epoch; durable identity before response; simulated lifecycle; no physical allocation',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
