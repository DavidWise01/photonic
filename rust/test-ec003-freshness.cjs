'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ec003-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-EC001-RECEIPT\0'+s);
try{for(let t=0;t<8;t++){let root=path.join(base,'state'+t);fs.mkdirSync(root);let floor=path.join(root,'clock.floor'),start=1700000000;fs.writeFileSync(floor,start+'\n');for(let e=1;e<=4;e++){let issued=start+100*e,nonce=hash('nonce'+t+'-'+e),text=['PHOTON16-EC001-V1','archive-'+t,e*4,hash('anchor'+t+'-'+e),hash('roster'+t),nonce,issued,''].join('\n'),file=path.join(base,'receipt'),p=pin(text);fs.writeFileSync(file,text);
let run=(now,ttl=60,n=nonce,c=p)=>spawnSync(bin,[root,file,c,n,String(now),String(ttl)],{encoding:'utf8'});let used=path.join(root,'used-'+nonce);
eq(run(issued-1).status,1);eq(run(issued+61).status,1);eq(run(issued,0).status,1);eq(run(issued,3601).status,1);eq(run(issued,60,hash('wrong')).status,1);eq(run(issued,60,hash('wrong'),hash('wrong')).status,1);eq(fs.existsSync(used),false);
let now=issued+60,r=run(now);eq(r.status,0);eq(r.stdout.includes('AGE 60 LOCAL_CLOCK_ONLY ISSUER_UNVERIFIED AUTHORITY_HOLD'),true);eq(fs.readFileSync(floor,'utf8'),now+'\n');let record=fs.readFileSync(used,'utf8');eq(run(now).status,1);eq(run(now-1).status,1);eq(fs.readFileSync(used,'utf8'),record);
fs.unlinkSync(used);eq(run(now-1).status,1);fs.writeFileSync(floor,issued+'\n');eq(run(now-1).status,0); // coordinated local rollback succeeds
eq(fs.existsSync(used),true);
}}
console.log(JSON.stringify({checks,histories:8,receipts:32,scope:'supplied clock, bounded age, local create-only nonce consumption and cooperative clock floor; coordinated rollback of local state succeeds; no issuer authentication, trusted clock or independent custody',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
