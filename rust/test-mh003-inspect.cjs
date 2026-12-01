'use strict';
// MH-003 exhaustive synthetic interruption masks from actual completed MH-002 evidence. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'mh003-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
const allowed=new Map([[8,'PREPARED_NO_JOURNAL'],[9,'JOURNAL_RETAINED'],[11,'CHECKPOINT_STAGED'],[15,'HIGHWATER_STAGED'],[31,'EVIDENCE_RETAINED'],[63,'CHALLENGE_CONSUMED'],[127,'SUCCESSOR_STAGED'],[512+63,'STATE_PUBLISHED_CLEANUP_PENDING'],[512+55,'STATE_PUBLISHED_HIGHWATER_PENDING'],[768+51,'HIGHWATER_PUBLISHED'],[768+179,'RECEIPT_RETAINED_CLEANUP_PENDING'],[768+178,'COMPLETE']]);
try{for(let t=0;t<8;t++){
const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t);fs.mkdirSync(root);fs.mkdirSync(custody);fs.writeFileSync(path.join(custody,'custody.lock'),'');
const old='ST002-STATE-V1\n0\n'+zero+'\n',oldfile=path.join(base,'old'),intentfile=path.join(base,'intent'),journalfile=path.join(base,'journal'),cp=path.join(base,'genesis-'+t);fs.writeFileSync(path.join(root,'state'),old);fs.writeFileSync(oldfile,old);
eq(run('sc001_checkpoint','issue',root,cp,zero).status,0);const ap=pin('PHOTON16-SC001-CHECKPOINT',fs.readFileSync(cp,'utf8')),high=path.join(custody,'highwater'),oldhigh='SC005-HIGHWATER-V1\n0\n'+ap+'\n';fs.writeFileSync(high,oldhigh);
const sp=pin('PHOTON16-ST002-STATE',old),nonce=hash('nonce'+t),batch=['PHOTON16-ST001-V1',zero,1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t);fs.writeFileSync(file,batch);
eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);fs.writeFileSync(intentfile,intent);
eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);const rp=pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(out,'utf8'));
eq(run('mh002_commit',root,out,rp,cp,ap,custody).status,0);
const n='00000000000000000001',receipt=path.join(custody,'transition-'+n),newcp=path.join(custody,'checkpoint-'+n),journal=fs.readFileSync(receipt,'utf8'),checkpoint=fs.readFileSync(newcp,'utf8'),newhigh=fs.readFileSync(high,'utf8'),next=fs.readFileSync(path.join(root,'state'),'utf8'),marker='ST003-USED-V1\n1\n'+ip+'\n';fs.writeFileSync(journalfile,journal);const jp=pin('PHOTON16-MH003-JOURNAL',journal);
const paths=[path.join(custody,'commit.pending'),newcp,path.join(custody,'highwater.pending'),path.join(root,'intent.pending'),path.join(root,'observation-'+n),path.join(root,'used-'+nonce),path.join(root,'state.pending'),receipt],values=[journal,checkpoint,newhigh,intent,intent,marker,next,journal];
const call=(p=jp)=>run('mh003_inspect',root,custody,oldfile,intentfile,out,journalfile,p);
for(let s=0;s<2;s++)for(let h=0;h<2;h++)for(let mask=0;mask<256;mask++){
fs.writeFileSync(path.join(root,'state'),s?next:old);fs.writeFileSync(high,h?newhigh:oldhigh);paths.forEach((p,i)=>{if(fs.existsSync(p))fs.unlinkSync(p);if(mask&(1<<i))fs.writeFileSync(p,values[i]);});
const before=snap(root),c=snap(custody),expected=allowed.get(s*512+h*256+mask)||'CONTRADICTORY',r=call();
eq(r.status,0);eq(r.stdout,'RECONCILIATION '+expected+' STATE '+s+' HIGHWATER '+h+' MASK '+mask+' OBSERVATION_ONLY RECOVERY_AUTHORITY_HOLD\n');eq(snap(root),before);eq(snap(custody),c);cases++;
}
let before=snap(root),c=snap(custody);eq(call(hash('wrong')).status,1);eq(snap(root),before);eq(snap(custody),c);
for(let i=0;i<8;i++){fs.writeFileSync(paths[i],values[i]+'x');before=snap(root);c=snap(custody);eq(call().status,1);eq(snap(root),before);eq(snap(custody),c);fs.writeFileSync(paths[i],values[i]);}
}
console.log(JSON.stringify({checks,cases,histories:8,scope:'synthetic exhaustive masks using actual MH-002 transition bytes, fixed journal pin, exact local artifacts, clean published inventory replay; earlier prefixes and reservation semantics not fully revalidated in partial states; no real crash, repair or independent custody',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
