'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),{build,verify,allow,hash}=require('./mh004-package.cjs');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'mh004-')),source=path.resolve(process.argv[2]),dest=path.join(tmp,'dist');let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},deny=f=>{assert.throws(f);checks++;cases++;};
try{
build(source,dest);const mf=path.join(dest,'manifest.json'),raw=fs.readFileSync(mf),p=hash(raw);
eq(verify(dest,p).files.length,8);eq(fs.readdirSync(dest).sort(),[...allow,'manifest.json'].sort());
for(const name of ['st003_commit','sa003_commit','sc004_commit','sc005_highwater','mh001_commit']){eq(fs.existsSync(path.join(source,name)),true);eq(fs.existsSync(path.join(dest,name)),false);}
deny(()=>build(source,dest));deny(()=>verify(dest,'0'.repeat(64)));
for(const name of allow){const f=path.join(dest,name),b=fs.readFileSync(f);eq(hash(b),hash(fs.readFileSync(path.join(source,name))));fs.appendFileSync(f,'x');deny(()=>verify(dest,p));fs.writeFileSync(f,b);fs.renameSync(f,f+'.bak');deny(()=>verify(dest,p));fs.renameSync(f+'.bak',f);fs.chmodSync(f,0o644);deny(()=>verify(dest,p));fs.chmodSync(f,0o755);fs.unlinkSync(f);fs.symlinkSync(path.join(source,name),f);deny(()=>verify(dest,p));fs.unlinkSync(f);fs.writeFileSync(f,b,{mode:0o755});eq(verify(dest,p).files.length,8);}
for(const name of ['st003_commit','sa003_commit','sc004_commit','sc005_highwater','mh001_commit']){const f=path.join(dest,name);fs.copyFileSync(path.join(source,name),f);deny(()=>verify(dest,p));fs.unlinkSync(f);}
let altered=JSON.parse(raw);altered.files[0].sha256='0'.repeat(64);fs.writeFileSync(mf,JSON.stringify(altered));deny(()=>verify(dest,p));deny(()=>verify(dest,hash(fs.readFileSync(mf))));fs.writeFileSync(mf,raw);
eq(verify(dest,p).files.length,8);
// Exercise actual bound transitions using only packaged entrypoints.
const r=spawnSync(process.execPath,[path.join(__dirname,'test-mh002-commit.cjs'),dest],{encoding:'utf8'});if(r.status!==0)throw Error(r.stderr);const nested=JSON.parse(r.stdout.trim());eq(nested.cases,32);eq(nested.checks,1032);
console.log(JSON.stringify({checks,cases,packaged_transition_checks:nested.checks,packaged_transitions:nested.cases,scope:'exact allowlisted package, fixed manifest pin, tamper rejection and actual packaged bound transitions; no OS-level access control, signature, independent custody or hostile filesystem qualification',authority:'HOLD'}));
}finally{fs.rmSync(tmp,{recursive:true,force:true})}
