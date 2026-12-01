'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc004-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{
for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero,prior=null;fs.writeFileSync(path.join(root,'state'),state);
 for(let seq=1;seq<=4;seq++){
 const cp=path.join(base,'cp-'+t+'-'+seq);eq(run('sc001_checkpoint','issue',root,cp,ancestor).status,0);
 const ce=fs.readFileSync(cp,'utf8'),ap=pin('PHOTON16-SC001-CHECKPOINT',ce),sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+seq);
 fs.writeFileSync(file,batch);eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
 const env=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',env),call=(a=cp,p=ap,r=rp)=>run('sc004_commit',root,out,r,a,p),before=snap(root);
 eq(call(cp,hash('wrong')).status,1);eq(snap(root),before);
 eq(call(cp,ap,hash('wrong')).status,1);eq(snap(root),before);
 eq(call(cp+'.missing').status,1);eq(snap(root),before);
 fs.writeFileSync(cp,ce+'x');eq(call().status,1);eq(snap(root),before);fs.writeFileSync(cp,ce);
 if(prior){eq(call(prior.cp,prior.ap).status,1);eq(snap(root),before);}
 const r=call();eq(r.status,0);eq(r.stdout.includes('ANCHOR '+ap+' RESERVATION '+rp),true);
 state='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);eq(fs.readFileSync(path.join(root,'observation-'+String(seq).padStart(20,'0')),'utf8'),intent);eq(fs.readFileSync(cp,'utf8'),ce);eq(fs.readFileSync(out,'utf8'),env);
 eq(call().status,1);eq(run('sa001_inventory',root).status,0);prev=bp;ancestor=ap;prior={cp,ap};cases++;
 }
}
console.log(JSON.stringify({checks,cases,histories:8,scope:'anchored guarded entry point under cooperative lock; fixed current checkpoint and reservation; legacy binaries remain callable; no independent custody or crash atomicity',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
