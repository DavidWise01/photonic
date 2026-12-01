'use strict';
// SC-001 isolated checkpoint qualification. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc001-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
try{
 for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero;fs.writeFileSync(path.join(root,'state'),state);
 for(let seq=0;seq<=4;seq++){
 const out=path.join(base,'checkpoint-'+t+'-'+seq),r=run('sa001_inventory',root);eq(r.status,0);
 const [,bytes,staged,n,sp,iv]=r.stdout.trim().split(' ');eq(n,String(seq));eq(staged,'0');
 const envelope=['SC001-CHECKPOINT-V1',ancestor,n,sp,iv,bytes,''].join('\n'),cp=pin('PHOTON16-SC001-CHECKPOINT',envelope);
 const call=(mode,...args)=>run('sc001_checkpoint',mode,root,out,...args);
 eq(call('issue',ancestor).stdout,'CHECKPOINT_ISSUED '+seq+' '+cp+' PREDECESSOR_UNVERIFIED AUTHORITY_HOLD\n');
 eq(fs.readFileSync(out,'utf8'),envelope);eq(call('issue',ancestor).status,1);
 eq(call('verify',ancestor,cp).stdout,'CHECKPOINT_MATCH '+seq+' '+cp+' PREDECESSOR_UNVERIFIED AUTHORITY_HOLD\n');
 eq(call('verify',hash('wrong'),cp).status,1);eq(call('verify',ancestor,hash('wrong')).status,1);
 fs.writeFileSync(out,envelope+'x');eq(call('verify',ancestor,cp).status,1);fs.writeFileSync(out,envelope);
 eq(run('sc001_checkpoint','issue',root,path.join(root,'checkpoint'),ancestor).status,1);
 if(seq<4){
 const nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq+1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate');
 fs.writeFileSync(file,batch);eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 eq(call('verify',ancestor,cp).status,1);eq(run('sc001_checkpoint','issue',root,out+'.pending',cp).status,1);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 const res=path.join(base,'reserve-'+t+'-'+seq);eq(run('sa002_reservation','issue',root,res,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
 const rp=pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(res,'utf8'));eq(run('sa003_commit',root,res,rp).status,0);
 eq(call('verify',ancestor,cp).status,1);eq(fs.readFileSync(out,'utf8'),envelope);
 prev=bp;state='ST002-STATE-V1\n'+(seq+1)+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);
 }
 ancestor=cp;cases++;
 }
 }
 console.log(JSON.stringify({checks,cases,histories:8,scope:'canonical clean-state checkpoint with caller predecessor and fixed external reference; actual guarded transitions; predecessor existence, external custody, rollback resistance and exclusive admission unqualified',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
