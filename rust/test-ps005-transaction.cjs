'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ps005-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.deepEqual(a,b);checks++};
function make(i){const root=path.join(base,String(i));fs.mkdirSync(root);for(const d of ['records','claims','highwater','transactions'])fs.mkdirSync(path.join(root,d));return root}
const run=(r,n)=>spawnSync(bin,[r,String(n)],{encoding:'utf8'});
const snapshot=r=>Object.fromEntries(['records','claims','highwater','transactions'].flatMap(d=>fs.readdirSync(path.join(r,d)).sort().map(n=>[d+'/'+n,fs.readFileSync(path.join(r,d,n),'utf8')])));
try{for(let i=0;i<128;i++){const r=make(i),a=run(r,0);eq(a.status,0);eq(a.stdout.trim(),'1');const stage=i%3+1;eq(run(r,stage).status,70+stage);const before=snapshot(r);eq(run(r,0).status,1);eq(snapshot(r),before);eq(run(r,0).status,1);eq(snapshot(r),before);eq(fs.readdirSync(path.join(r,'transactions')).length,stage===3?5:4); }
const clean=make('clean');for(let i=1;i<=32;i++){const a=run(clean,0);eq(a.status,0);eq(a.stdout.trim(),String(i));}eq(fs.readdirSync(path.join(clean,'transactions')).length,96);
console.log(JSON.stringify({interruptedHistories:128,cleanSessions:32,checks,scope:'process exit after synchronized stages; no power loss; exclusive caller',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
