'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa002-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
try{for(let t=0;t<8;t++){let root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,sf=path.join(root,'state');fs.writeFileSync(sf,state);
for(let seq=1;seq<=4;seq++){
 let sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),pending=path.join(root,'intent.pending'),out=path.join(base,'reservation-'+t+'-'+seq);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 let intent=fs.readFileSync(pending,'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),r=run('sa001_inventory',root);eq(r.status,0);let [,retained,staged,n,stpin,inv]=r.stdout.trim().split(' ');eq(stpin,sp);
 let call=(mode,s=sp,v=inv,i=ip,o=out)=>run('sa002_reservation',mode,root,o,s,v,i);
 eq(call('issue',hash('bad')).status,1);eq(call('issue',sp,hash('bad')).status,1);eq(call('issue',sp,inv,hash('bad')).status,1);eq(call('issue',sp,inv,ip,path.join(root,'reservation')).status,1);eq(fs.existsSync(out),false);
 let peak=Number(retained)+2*Number(staged)+201,expected=['SA002-RESERVATION-V1',sp,inv,ip,retained,staged,n,1048576,1024,peak,''].join('\n'),rp=pin('PHOTON16-SA002-RESERVATION',expected);
 r=call('issue');eq(r.status,0);eq(r.stdout,'RESERVATION_ISSUED '+rp+' PEAK '+peak+' AUTHENTICATION_UNVERIFIED AUTHORITY_HOLD\n');eq(fs.readFileSync(out,'utf8'),expected);eq(call('issue').status,1);
 r=call('verify');eq(r.status,0);eq(r.stdout,'RESERVATION_MATCH '+rp+' PEAK '+peak+' AUTHENTICATION_UNVERIFIED AUTHORITY_HOLD\n');
 fs.writeFileSync(out,expected.replace(String(peak)+'\n','0\n'));eq(call('verify').status,1);fs.writeFileSync(out,expected);
 let replacement=intent.replace('unavailable','invalid');fs.writeFileSync(pending,replacement);eq(call('verify').status,1);fs.writeFileSync(pending,intent);eq(call('verify').status,0);
 eq(fs.readFileSync(sf,'utf8'),state);eq(run('st003_commit',root,sp,ip,nonce).status,0);eq(call('verify').status,1);eq(fs.readFileSync(out,'utf8'),expected);
 state='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';prev=bp;cases++;
}}console.log(JSON.stringify({checks,cases,histories:8,scope:'create-only inventory-bound reservation; exact recomputation under cooperative lock; external envelope path; no signature, independent custody, persistent capacity allocation or enforcement in legacy commit',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
