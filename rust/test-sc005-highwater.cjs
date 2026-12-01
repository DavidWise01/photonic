'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc005-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{
for(let t=0;t<8;t++){
 const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t);fs.mkdirSync(root);fs.mkdirSync(custody);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero,prior=null;fs.writeFileSync(path.join(root,'state'),state);
 const high=path.join(custody,'highwater'),pending=path.join(custody,'highwater.pending');
 for(let seq=0;seq<=4;seq++){
 const cp=path.join(base,'cp-'+t+'-'+seq);eq(run('sc001_checkpoint','issue',root,cp,ancestor).status,0);const ce=fs.readFileSync(cp,'utf8'),ap=pin('PHOTON16-SC001-CHECKPOINT',ce);
 const record='SC005-HIGHWATER-V1\n'+seq+'\n'+ap+'\n';
 if(seq===0){fs.writeFileSync(high,record,{flag:'wx'});fs.writeFileSync(path.join(custody,'custody.lock'),'');}
 else{
 const call=(a=prior.cp,p=prior.ap,b=cp,q=ap)=>run('sc005_highwater',root,custody,a,p,b,q),before=snap(root),old=fs.readFileSync(high,'utf8');
 eq(call(prior.cp,hash('wrong')).status,1);eq(fs.readFileSync(high,'utf8'),old);
 eq(call(prior.cp,prior.ap,cp,hash('wrong')).status,1);eq(fs.readFileSync(high,'utf8'),old);
 eq(call(cp,ap,prior.cp,prior.ap).status,1);eq(call(prior.cp,prior.ap,prior.cp,prior.ap).status,1);
 fs.writeFileSync(pending,'interrupted',{flag:'wx'});eq(call().status,1);eq(fs.readFileSync(pending,'utf8'),'interrupted');eq(fs.readFileSync(high,'utf8'),old);fs.unlinkSync(pending);
 fs.writeFileSync(high,'corrupt');eq(call().status,1);eq(fs.readFileSync(high,'utf8'),'corrupt');fs.writeFileSync(high,old);
 let r=call();eq(r.status,0);eq(r.stdout,'HIGHWATER_ADVANCED '+(seq-1)+' '+seq+' '+ap+' LOCAL_CUSTODY_ONLY RECOVERY_UNVERIFIED AUTHORITY_HOLD\n');eq(fs.readFileSync(high,'utf8'),record);eq(fs.existsSync(pending),false);
 eq(call().status,1);eq(fs.readFileSync(high,'utf8'),record);eq(snap(root),before);
 // Deliberately restore only the local highwater in an isolated fixture.
 fs.writeFileSync(high,old);eq(call().status,0);eq(fs.readFileSync(high,'utf8'),record);eq(snap(root),before);
 eq(fs.readFileSync(cp,'utf8'),ce);eq(fs.readFileSync(prior.cp,'utf8'),prior.ce);cases++;
 }
 if(seq<4){
 const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq+1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+seq);
 fs.writeFileSync(file,batch);eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
 eq(run('sc004_commit',root,out,pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(out,'utf8')),cp,ap).status,0);
 prev=bp;state='ST002-STATE-V1\n'+(seq+1)+'\n'+bp+'\n';
 }
 ancestor=ap;prior={cp,ap,ce};
 }
}
console.log(JSON.stringify({checks,cases,histories:8,scope:'separate local custody directory, dual cooperative locks, exact historical checkpoint verification, create-only staging and atomic highwater pointer replacement; local highwater restoration revives advancement; no independent custody or power-loss recovery',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
