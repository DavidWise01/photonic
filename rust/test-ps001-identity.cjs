'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),{execFile}=require('node:child_process'),{promisify}=require('node:util');
const run=promisify(execFile),bin=path.resolve(process.argv[2]);
(async()=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'ps001-'));let checks=0;const seen=new Set(),epochs=new Set();try{
for(let batch=0;batch<16;batch++){const results=await Promise.all(Array.from({length:16},()=>run(bin,[root])));for(const {stdout} of results){const keys=stdout.trim().split(',');assert.equal(keys.length,9);checks++;const epoch=keys[0].split(':')[0];assert.ok(!epochs.has(epoch));epochs.add(epoch);checks++;for(let i=0;i<9;i++){const k=keys[i],parts=k.split(':');assert.deepEqual(parts,[epoch,String(i+1),String(i%3),String(Math.floor(i/3)+1)]);assert.ok(!seen.has(k));seen.add(k);checks+=2;}}}
assert.equal(fs.readdirSync(root).length,256);checks++;fs.writeFileSync(path.join(root,'epoch-'+String(257).padStart(20,'0')),'');const next=await run(bin,[root]);assert.equal(next.stdout.split(':')[0],'258');checks++;fs.writeFileSync(path.join(root,'foreign'),'');await assert.rejects(run(bin,[root]));checks++;
console.log(JSON.stringify({sessions:257,uniqueIdentities:seen.size+9,checks,scope:'native Linux persistent claims; trusted directory; no rollback protection',authority:'HOLD'}));
}finally{fs.rmSync(root,{recursive:true,force:true})}})().catch(e=>{console.error(e);process.exitCode=1});
