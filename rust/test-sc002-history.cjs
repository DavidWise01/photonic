'use strict';
// SC-002 fixed historical checkpoints across actual guarded transitions. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc002-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,transitions=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snapshot=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{
 for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero;fs.writeFileSync(path.join(root,'state'),state);const checkpoints=[];
 for(let seq=0;seq<=4;seq++){
 const r=run('sa001_inventory',root);eq(r.status,0);let [,bytes,staged,n,sp,iv]=r.stdout.trim().split(' ');eq(n,String(seq));
 const out=path.join(base,'cp-'+t+'-'+seq);eq(run('sc001_checkpoint','issue',root,out,ancestor).status,0);
 const env=fs.readFileSync(out,'utf8'),cp=pin('PHOTON16-SC001-CHECKPOINT',env);checkpoints.push({out,env,cp,k:seq,bytes});ancestor=cp;
 const verify=(c,p=c.cp)=>run('sc002_history',root,c.out,p);
 for(const c of checkpoints){
 const before=snapshot(root),v=verify(c);eq(v.status,0);eq(v.stdout,'HISTORICAL_MATCH '+c.k+' CURRENT '+seq+' CHECKPOINT '+c.cp+' PREFIX_BYTES '+c.bytes+' PREDECESSOR_UNVERIFIED AUTHORITY_HOLD\n');eq(snapshot(root),before);
 eq(verify(c,hash('wrong')).status,1);eq(snapshot(root),before);
 fs.writeFileSync(c.out,c.env+'x');eq(verify(c).status,1);fs.writeFileSync(c.out,c.env);
 const f=c.env.split('\n');f[4]=hash('replacement');const replacement=f.join('\n');fs.writeFileSync(c.out,replacement);eq(verify(c,pin('PHOTON16-SC001-CHECKPOINT',replacement)).status,1);fs.writeFileSync(c.out,c.env);
 cases++;
 }
 if(seq>0){const ev=path.join(root,'observation-'+String(seq).padStart(20,'0')),original=fs.readFileSync(ev,'utf8');fs.writeFileSync(ev,original.replace('unavailable','invalid'));eq(verify(checkpoints[0]).status,1);fs.writeFileSync(ev,original);}
 if(seq<4){
 const nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq+1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate');fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);eq(verify(checkpoints[0]).status,1);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 const res=path.join(base,'reserve-'+t+'-'+seq);eq(run('sa002_reservation','issue',root,res,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
 eq(run('sa003_commit',root,res,pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(res,'utf8'))).status,0);
 prev=bp;state='ST002-STATE-V1\n'+(seq+1)+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);transitions++;
 }
 }
 }
 console.log(JSON.stringify({checks,cases,transitions,histories:8,scope:'full clean current inventory scan followed by historical prefix reconstruction under same cooperative lock; fixed checkpoint pin; caller predecessor and independent custody unverified; no current-state mutation or rollback protection',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
