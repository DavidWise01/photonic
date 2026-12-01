'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa003-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
try{for(let t=0;t<8;t++){let root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,sf=path.join(root,'state');fs.writeFileSync(sf,state);
for(let seq=1;seq<=4;seq++){
 let sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),pending=path.join(root,'intent.pending'),out=path.join(base,'reservation-'+t+'-'+seq),ev=path.join(root,'observation-'+String(seq).padStart(20,'0')),used=path.join(root,'used-'+nonce);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 let intent=fs.readFileSync(pending,'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),r=run('sa001_inventory',root);eq(r.status,0);let [,retained,staged,n,stpin,inv]=r.stdout.trim().split(' ');eq(stpin,sp);
 let peak=Number(retained)+2*Number(staged)+201,call=(p=rp,o=out)=>run('sa003_commit',root,o,p);
 eq(run('sa002_reservation','issue',root,out,sp,inv,ip).status,0);let envelope=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',envelope);
 const snapshot=()=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,fs.readFileSync(path.join(root,n)).toString('hex')]));
 let before=snapshot();eq(call(hash('wrong')).status,1);eq(snapshot(),before);eq(call(rp,out+'.missing').status,1);eq(snapshot(),before);
 fs.writeFileSync(out,envelope+'x');eq(call().status,1);eq(snapshot(),before);fs.writeFileSync(out,envelope);
 fs.writeFileSync(path.join(root,'extra'),'x');let extra=snapshot();eq(call().status,1);eq(snapshot(),extra);fs.unlinkSync(path.join(root,'extra'));
 fs.writeFileSync(pending,intent.replace('unavailable','invalid'));let changed=snapshot();eq(call().status,1);eq(snapshot(),changed);fs.writeFileSync(pending,intent);
 let next='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';r=call();eq(r.status,0);eq(r.stdout,'GUARDED_COMMIT '+seq+' '+pin('PHOTON16-ST002-STATE',next)+' RESERVATION '+rp+' PEAK '+peak+' RECOVERY_UNVERIFIED AUTHORITY_HOLD\n');eq(fs.readFileSync(sf,'utf8'),next);eq(fs.readFileSync(ev,'utf8'),intent);eq(fs.readFileSync(used,'utf8'),'ST003-USED-V1\n'+seq+'\n'+ip+'\n');eq(fs.existsSync(pending),false);eq(fs.readFileSync(out,'utf8'),envelope);eq(call().status,1);eq(run('sa001_inventory',root).status,0);
 state=next;prev=bp;cases++;
}}console.log(JSON.stringify({checks,cases,histories:8,scope:'guarded native commit recomputes inventory and exact reservation under one cooperative lock; legacy direct commit remains; no physical allocator, crash recovery, hostile filesystem or independent custody',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
