'use strict';
// MH-002 dual-directory bound publication; no simulated crash claims. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'mh002-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{for(let t=0;t<8;t++){
 const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t);fs.mkdirSync(root);fs.mkdirSync(custody);fs.writeFileSync(path.join(custody,'custody.lock'),'');
 let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero;fs.writeFileSync(path.join(root,'state'),state);
 let cp=path.join(base,'genesis-'+t);eq(run('sc001_checkpoint','issue',root,cp,zero).status,0);let ap=pin('PHOTON16-SC001-CHECKPOINT',fs.readFileSync(cp,'utf8'));
 const high=path.join(custody,'highwater'),jp=path.join(custody,'commit.pending'),hp=path.join(custody,'highwater.pending');fs.writeFileSync(high,'SC005-HIGHWATER-V1\n0\n'+ap+'\n',{flag:'wx'});
 for(let seq=1;seq<=4;seq++){
 const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+seq);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);const rp=pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(out,'utf8'));
 const call=()=>run('mh002_commit',root,out,rp,cp,ap,custody),before=snap(root),old=fs.readFileSync(high,'utf8'),n=String(seq).padStart(20,'0'),receipt=path.join(custody,'transition-'+n),newcp=path.join(custody,'checkpoint-'+n);
 for(const p of [jp,hp,receipt,newcp]){
 fs.writeFileSync(p,'conflict',{flag:'wx'});const c=snap(custody);eq(call().status,1);eq(snap(root),before);eq(snap(custody),c);fs.unlinkSync(p);}
 fs.writeFileSync(high,'corrupt');eq(call().status,1);eq(snap(root),before);fs.writeFileSync(high,old);
 const result=call();eq(result.status,0);const ce=fs.readFileSync(newcp,'utf8'),np=pin('PHOTON16-SC001-CHECKPOINT',ce);
 eq(fs.readFileSync(high,'utf8'),'SC005-HIGHWATER-V1\n'+seq+'\n'+np+'\n');eq(fs.existsSync(jp),false);eq(fs.existsSync(hp),false);
 state='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);
 const final=run('sa001_inventory',root);eq(final.status,0);let [,bytes,staged,count,ns,iv]=final.stdout.trim().split(' ');
 eq(ce,['SC001-CHECKPOINT-V1',ap,count,ns,iv,bytes,''].join('\n'));eq(count,String(seq));eq(staged,'0');
 eq(fs.readFileSync(receipt,'utf8'),['MH002-COMMIT-V1',seq-1,ap,seq,np,ip,rp,ns,iv,bytes,''].join('\n'));
 eq(run('sc002_history',root,newcp,np).status,0);eq(run('sc003_successor',root,cp,ap,newcp,np).status,0);
 const rb=snap(root),cb=snap(custody);eq(call().status,1);eq(snap(root),rb);eq(snap(custody),cb);
 prev=bp;cp=newcp;ap=np;cases++;
 }
}console.log(JSON.stringify({checks,cases,histories:8,scope:'commit journal and predicted checkpoint staged before observation publication; both locks held; exact successor inventory rechecked, highwater advanced, journal retained create-only; synthetic preexisting conflict tests, not actual crash or independent custody; custody bytes outside observation quota',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
