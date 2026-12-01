'use strict';
// SA-004 synthetic competing successors and coordinated rollback; isolated fixtures only. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa004-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snapshot=root=>Object.fromEntries(fs.readdirSync(root).sort().map(n=>[n,fs.readFileSync(path.join(root,n)).toString('hex')]));
const restore=(root,s)=>{for(const n of fs.readdirSync(root))fs.unlinkSync(path.join(root,n));for(const [n,v] of Object.entries(s))fs.writeFileSync(path.join(root,n),Buffer.from(v,'hex'));};
try{for(let t=0;t<8;t++){let root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero;fs.writeFileSync(path.join(root,'state'),state);fs.writeFileSync(path.join(root,'custody.lock'),'');
for(let seq=1;seq<=4;seq++){
 const sp=pin('PHOTON16-ST002-STATE',state),start=snapshot(root),file=path.join(base,'candidate');
 function prepare(branch){
 const nonce=hash(t+':'+seq+':'+branch),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash(branch+t),'unavailable',hash('C'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 let intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),r=run('sa001_inventory',root);eq(r.status,0);let [,retained,staged,n,stpin,inv]=r.stdout.trim().split(' ');eq(stpin,sp);
 let out=path.join(base,'reservation-'+t+'-'+seq+'-'+branch);eq(run('sa002_reservation','issue',root,out,sp,inv,ip).status,0);let envelope=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',envelope);
 return {out,rp,bp,inv,ip,nonce,envelope,snap:snapshot(root)};
 }
 const a=prepare('A');let before=snapshot(root);
 eq(run('st002_prepare',root,file,sp,a.bp,a.nonce).status,1);eq(snapshot(root),before);
 restore(root,start);const b=prepare('B');eq(a.inv===b.inv,false);eq(a.rp===b.rp,false);
 const commit=x=>run('sa003_commit',root,x.out,x.rp);
 before=snapshot(root);eq(commit(a).status,1);eq(snapshot(root),before);
 eq(run('sa002_reservation','verify',root,a.out,sp,a.inv,a.ip).status,1);
 eq(commit(b).status,0);const bCommitted=snapshot(root);eq(commit(a).status,1);eq(commit(b).status,1);eq(snapshot(root),bCommitted);
 // Restoring the entire old prepared state revives its reservation.
 restore(root,a.snap);eq(run('sa002_reservation','verify',root,a.out,sp,a.inv,a.ip).status,0);eq(commit(a).status,0);let aCommitted=snapshot(root);eq(aCommitted.state===bCommitted.state,false);
 eq(run('sa001_inventory',root).status,0);
 eq(fs.readFileSync(a.out,'utf8'),a.envelope);eq(fs.readFileSync(b.out,'utf8'),b.envelope);
 // Preserve the selected branch for the next fixture; never applied to production.
 restore(root,bCommitted);eq(snapshot(root),bCommitted);state='ST002-STATE-V1\n'+seq+'\n'+b.bp+'\n';prev=b.bp;eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);cases++;
}}console.log(JSON.stringify({checks,cases,histories:8,scope:'synthetic competing prepared branches; stale reservation denial; complete local rollback revives old reservation; fixture restoration is test-only; no independent monotonic custody or concurrent process qualification',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
