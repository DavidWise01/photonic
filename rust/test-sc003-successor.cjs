'use strict';
// SC-003 strict historical successor pairs and adversarial repinning. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc003-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,transitions=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snapshot=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{
 for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero;fs.writeFileSync(path.join(root,'state'),state);const cps=[];
 for(let seq=0;seq<=4;seq++){
 const inv=run('sa001_inventory',root);eq(inv.status,0);const sp=inv.stdout.trim().split(' ')[4];
 const out=path.join(base,'cp-'+t+'-'+seq);eq(run('sc001_checkpoint','issue',root,out,ancestor).status,0);
 const env=fs.readFileSync(out,'utf8'),cp=pin('PHOTON16-SC001-CHECKPOINT',env);cps.push({out,env,cp,k:seq});ancestor=cp;
 if(seq<4){
 const nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq+1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate');fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),prepared=run('sa001_inventory',root);eq(prepared.status,0);
 const res=path.join(base,'reserve-'+t+'-'+seq);eq(run('sa002_reservation','issue',root,res,sp,prepared.stdout.trim().split(' ')[5],ip).status,0);
 eq(run('sa003_commit',root,res,pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(res,'utf8'))).status,0);
 prev=bp;state='ST002-STATE-V1\n'+(seq+1)+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);transitions++;
 }
 }
 const call=(a,b,ap=a.cp,bp=b.cp)=>run('sc003_successor',root,a.out,ap,b.out,bp);
 const before=snapshot(root);
 for(const a of cps)for(const b of cps){
 const r=call(a,b),ok=b.k===a.k+1;eq(r.status,ok?0:1);
 if(ok)eq(r.stdout,'SUCCESSOR_MATCH '+a.k+' '+b.k+' CURRENT 4 OLD '+a.cp+' NEW '+b.cp+' CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');
 eq(snapshot(root),before);cases++;
 }
 for(let i=0;i<4;i++){
 const a=cps[i],b=cps[i+1];eq(call(a,b,hash('bad')).status,1);eq(call(a,b,a.cp,hash('bad')).status,1);
 const fields=b.env.split('\n');fields[1]=hash('wrong predecessor');let modified=fields.join('\n');fs.writeFileSync(b.out,modified);eq(call(a,b,a.cp,pin('PHOTON16-SC001-CHECKPOINT',modified)).status,1);
 fields[1]=a.cp;fields[4]=hash('wrong inventory');modified=fields.join('\n');fs.writeFileSync(b.out,modified);eq(call(a,b,a.cp,pin('PHOTON16-SC001-CHECKPOINT',modified)).status,1);fs.writeFileSync(b.out,b.env);
 eq(snapshot(root),before);eq(call(a,b).status,0);
 }
 // A non-adjacent checkpoint may directly link a retained older checkpoint:
 // strict increase, not an assumed unit step.
 const a=cps[0],b=cps[4],fields=b.env.split('\n');fields[1]=a.cp;const linked=fields.join('\n');fs.writeFileSync(b.out,linked);eq(call(a,b).status,1);eq(call(a,b,a.cp,pin('PHOTON16-SC001-CHECKPOINT',linked)).status,0);fs.writeFileSync(b.out,b.env);
 eq(snapshot(root),before);
 }
 console.log(JSON.stringify({checks,cases,transitions,histories:8,scope:'two fixed historical prefixes verified under one cooperative lock; strictly increasing linked checkpoint pair, skips permitted; repinned valid link can pass; no independent custody or monotonic external authority',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
