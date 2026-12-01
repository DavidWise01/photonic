'use strict';
// MH-001 mandatory local highwater check before publication; isolated fixtures. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'mh001-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
try{for(let t=0;t<8;t++){
 const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t);fs.mkdirSync(root);fs.mkdirSync(custody);fs.writeFileSync(path.join(custody,'custody.lock'),'');
 let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ancestor=zero,prior=null;fs.writeFileSync(path.join(root,'state'),state);
 const high=path.join(custody,'highwater'),pending=path.join(custody,'highwater.pending');
 for(let seq=1;seq<=4;seq++){
 const cp=path.join(base,'cp-'+t+'-'+seq);eq(run('sc001_checkpoint','issue',root,cp,ancestor).status,0);const ce=fs.readFileSync(cp,'utf8'),ap=pin('PHOTON16-SC001-CHECKPOINT',ce),record='SC005-HIGHWATER-V1\n'+(seq-1)+'\n'+ap+'\n';
 if(!prior)fs.writeFileSync(high,record,{flag:'wx'});else eq(run('sc005_highwater',root,custody,prior.cp,prior.ap,cp,ap).status,0);
 const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+seq);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
 eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
 const env=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',env),call=()=>run('mh001_commit',root,out,rp,cp,ap,custody),before=snap(root);
 for(const bad of ['SC005-HIGHWATER-V1\n'+seq+'\n'+ap+'\n','SC005-HIGHWATER-V1\n'+(seq-1)+'\n'+hash('wrong')+'\n',prior?prior.record:'corrupt']){
 fs.writeFileSync(high,bad);eq(call().status,1);eq(snap(root),before);eq(fs.readFileSync(high,'utf8'),bad);}
 fs.unlinkSync(high);eq(call().status,1);eq(snap(root),before);eq(fs.existsSync(high),false);fs.writeFileSync(high,record);
 fs.writeFileSync(pending,'interrupted',{flag:'wx'});eq(call().status,1);eq(snap(root),before);eq(fs.readFileSync(pending,'utf8'),'interrupted');fs.unlinkSync(pending);
 eq(call().status,0);eq(fs.readFileSync(high,'utf8'),record);
 state='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);eq(fs.readFileSync(cp,'utf8'),ce);eq(fs.readFileSync(out,'utf8'),env);
 eq(call().status,1);eq(run('sa001_inventory',root).status,0);prev=bp;ancestor=ap;prior={cp,ap,record};cases++;
 }
}console.log(JSON.stringify({checks,cases,histories:8,scope:'mandatory local highwater match under both cooperative locks before guarded publication; missing, stale, future, conflicting and pending highwater denial; highwater advancement remains separate, legacy bypass and coordinated rollback remain; no independent custody',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
