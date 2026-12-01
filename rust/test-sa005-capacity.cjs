'use strict';
// SA-005 real canonical retained files, synthetic historical generation, actual boundary publication. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa005-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snapshot=root=>hash(fs.readdirSync(root).sort().map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n'));
const retainedSnapshot=root=>hash(fs.readdirSync(root).filter(n=>n.startsWith('observation-')||n.startsWith('used-')).sort().map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n'));
try{for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);fs.writeFileSync(path.join(root,'custody.lock'),'');
 let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,retained=0;
 function candidate(seq){let sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),t%2?'invalid':'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),intent='ST002-INTENT-V1\n'+sp+'\n'+bp+'\n'+batch,ip=pin('PHOTON16-ST002-INTENT',intent),marker='ST003-USED-V1\n'+seq+'\n'+ip+'\n',next='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';return {sp,nonce,batch,bp,intent,ip,marker,next};}
 // Build real retained artifacts directly to avoid quadratic subprocess replay.
 for(let seq=1;seq<=1023;seq++){let c=candidate(seq);fs.writeFileSync(path.join(root,'observation-'+String(seq).padStart(20,'0')),c.intent,{flag:'wx'});fs.writeFileSync(path.join(root,'used-'+c.nonce),c.marker,{flag:'wx'});retained+=Buffer.byteLength(c.intent)+Buffer.byteLength(c.marker);state=c.next;prev=c.bp;}
 fs.writeFileSync(path.join(root,'state'),state);retained+=Buffer.byteLength(state);
 let r=run('sa001_inventory',root);eq(r.status,0);let [,bytes,staged,n]=r.stdout.trim().split(' ');eq(Number(bytes),retained);eq(staged,'0');eq(n,'1023');
 let c=candidate(1024),file=path.join(base,'candidate'),out=path.join(base,'reservation-'+t),oldNames=fs.readdirSync(root).filter(n=>n.startsWith('observation-')||n.startsWith('used-')).sort(),oldDigest=hash(oldNames.map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n'));
 fs.writeFileSync(file,c.batch);eq(run('st002_prepare',root,file,c.sp,c.bp,c.nonce).status,0);
 r=run('sa001_inventory',root);eq(r.status,0);let [,b,s,count,sp,inv]=r.stdout.trim().split(' ');eq(Number(b),retained);eq(Number(s),Buffer.byteLength(c.intent));eq(count,'1023');eq(sp,c.sp);
 eq(run('sa002_reservation','issue',root,out,sp,inv,c.ip).status,0);let envelope=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',envelope);eq(run('sa003_commit',root,out,rp).status,0);
 eq(hash(oldNames.map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n')),oldDigest);
 state=c.next;prev=c.bp;r=run('sa001_inventory',root);eq(r.status,0);let [,fullBytes,fullStaged,fullCount]=r.stdout.trim().split(' ');eq(fullCount,'1024');eq(fullStaged,'0');eq(Number(fullBytes)<1048576,true);
 let fullHistory=retainedSnapshot(root);c=candidate(1025);fs.writeFileSync(file,c.batch);eq(run('st002_prepare',root,file,c.sp,c.bp,c.nonce).status,0);
 r=run('sa001_inventory',root);eq(r.status,0);let [,b2,s2,n2,sp2,inv2]=r.stdout.trim().split(' ');eq(n2,'1024');
 const peak=Number(b2)+2*Number(s2)+201;eq(peak<1048576,true);let before=snapshot(root),denied=path.join(base,'denied-'+t);
 eq(run('sa002_reservation','issue',root,denied,sp2,inv2,c.ip).status,1);eq(fs.existsSync(denied),false);eq(snapshot(root),before);
 // Even a caller-constructed internally matching envelope cannot override record ceiling.
 let fake=['SA002-RESERVATION-V1',sp2,inv2,c.ip,b2,s2,n2,1048576,1024,peak,''].join('\n');fs.writeFileSync(denied,fake);
 eq(run('sa003_commit',root,denied,pin('PHOTON16-SA002-RESERVATION',fake)).status,1);eq(snapshot(root),before);eq(retainedSnapshot(root),fullHistory);eq(fs.readFileSync(path.join(root,'state'),'utf8'),state);eq(fs.existsSync(path.join(root,'observation-00000000000000001025')),false);cases++;
 }}console.log(JSON.stringify({checks,cases,histories:8,records_per_history:1024,scope:'actual canonical retained files generated synthetically, guarded 1024th publication and 1025th denial; record ceiling reached before byte ceiling; preparation still allowed, pending intent retained; no physical disk quota, independent custody or legacy bypass closure',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
