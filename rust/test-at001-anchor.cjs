'use strict';
// AT-001 external-pin comparison, not independent custody. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'at001-')),bins=path.resolve(process.argv[2]),zero='0'.repeat(64);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++},hash=b=>crypto.createHash('sha256').update(b).digest('hex'),anchor=b=>hash(Buffer.concat([Buffer.from('PHOTON16-AT001-ANCHOR\0'),b]));
const run=(b,...args)=>spawnSync(path.join(bins,b),args.map(String),{encoding:'utf8'});
try{for(let t=0;t<8;t++){let root=path.join(base,'a'+t),d=path.join(root,'requests');fs.mkdirSync(d,{recursive:true});let predecessor=zero;
for(let e=1;e<=4;e++){let id='r'+e;eq(run('si003_epoch',root,'A',id,0,256,e).status,0);for(const k of ['C','O','R'])eq(run('si003_epoch',root,k,id).status,0);
let cp=path.join(base,'cp'+t+'-'+e),env=path.join(base,'env'+t+'-'+e),alt=env+'-alt',archive='archive-'+t;
eq(run('ta004_suffix',root,'seal',cp).status,0);let cpBytes=fs.readFileSync(cp);let issued=run('at001_anchor','issue',archive,predecessor,cp,env);eq(issued.status,0);let bytes=fs.readFileSync(env),pin=anchor(bytes);eq(issued.stdout,'ANCHOR_CANDIDATE '+pin+' CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');
const verify=(a,p,c,v,h)=>run('at001_anchor','verify',a,p,c,v,h);
eq(verify(archive,predecessor,cp,env,pin).status,0);
eq(verify(archive+'-other',predecessor,cp,env,pin).status,1);
eq(verify(archive,'f'.repeat(64),cp,env,pin).status,1);
eq(verify(archive,predecessor,cp,env,'f'.repeat(64)).status,1);
eq(run('at001_anchor','issue',archive,predecessor,cp,env).status,1);eq(fs.readFileSync(env).equals(bytes),true);
fs.writeFileSync(env,Buffer.concat([bytes,Buffer.from('\n')]));eq(verify(archive,predecessor,cp,env,pin).status,1);fs.writeFileSync(env,bytes);
fs.writeFileSync(cp,Buffer.concat([cpBytes,Buffer.from('extra\n')]));eq(verify(archive,predecessor,cp,env,pin).status,1);fs.writeFileSync(cp,cpBytes);
eq(run('at001_anchor','issue',archive+'-other',predecessor,cp,alt).status,0);let altPin=anchor(fs.readFileSync(alt));eq(verify(archive+'-other',predecessor,cp,alt,pin).status,1);eq(verify(archive+'-other',predecessor,cp,alt,altPin).status,0);
eq(fs.readFileSync(cp).equals(cpBytes),true);eq(fs.readFileSync(env).equals(bytes),true);predecessor=pin;
}}
console.log(JSON.stringify({checks,histories:8,envelopes:32,scope:'canonical checkpoint envelope and fixed externally supplied pin comparison; replacing both envelope and supplied pin can pass; no independent custody, predecessor existence, high-water or prefix byte verification',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
