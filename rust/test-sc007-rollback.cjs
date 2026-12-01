'use strict';
// SC-007 integrated rollback adversary; isolated synthetic fixture restoration. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sc007-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,transitions=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=root=>Object.fromEntries(fs.readdirSync(root).sort().map(n=>[n,fs.readFileSync(path.join(root,n)).toString('hex')]));
const restore=(root,s)=>{for(const n of fs.readdirSync(root))fs.unlinkSync(path.join(root,n));for(const [n,v] of Object.entries(s))fs.writeFileSync(path.join(root,n),Buffer.from(v,'hex'));};
try{for(let t=0;t<8;t++){
const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t);fs.mkdirSync(root);fs.mkdirSync(custody);
let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero;fs.writeFileSync(path.join(root,'state'),state);fs.writeFileSync(path.join(custody,'custody.lock'),'');
const high=path.join(custody,'highwater');
function checkpoint(name,ancestor){const file=path.join(base,name+'-'+t);eq(run('sc001_checkpoint','issue',root,file,ancestor).status,0);const env=fs.readFileSync(file,'utf8');return {file,env,pin:pin('PHOTON16-SC001-CHECKPOINT',env)};}
const genesis=checkpoint('genesis',zero),hw=(n,c)=>'SC005-HIGHWATER-V1\n'+n+'\n'+c.pin+'\n';fs.writeFileSync(high,hw(0,genesis),{flag:'wx'});
function history(c,p=c.pin){return run('sc002_history',root,c.file,p)}
function advance(a,b){return run('sc005_highwater',root,custody,a.file,a.pin,b.file,b.pin)}
function prepare(n,branch,anchor){
const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+n+':'+branch),batch=['PHOTON16-ST001-V1',prev,n,nonce,hash(branch+t),'unavailable',hash('C'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+n+'-'+branch);fs.writeFileSync(file,batch);
eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);
const env=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',env);return {out,rp,bp,anchor,env,prepared:snap(root),next:'ST002-STATE-V1\n'+n+'\n'+bp+'\n'};
}
function commit(x){return run('sc004_commit',root,x.out,x.rp,x.anchor.file,x.anchor.pin)}
const first=prepare(1,'first',genesis);eq(commit(first).status,0);transitions++;state=first.next;prev=first.bp;
const c1=checkpoint('c1',genesis.pin);eq(advance(genesis,c1).status,0);
const oldRoot=snap(root),oldCustody=snap(custody);
const a=prepare(2,'A',c1);eq(commit(a).status,0);transitions++;
const ca=checkpoint('ca',c1.pin);eq(advance(c1,ca).status,0);eq(history(ca).status,0);
const aRoot=snap(root),aCustody=snap(custody);eq(history(c1).status,0);eq(commit(a).status,1);cases++;
// Restore transaction history only; latest fixed checkpoint and highwater remain.
restore(root,oldRoot);eq(history(ca).status,1);eq(history(c1).status,0);eq(fs.readFileSync(high,'utf8'),hw(2,ca));
let before=snap(root);eq(advance(genesis,c1).status,1);eq(snap(root),before);eq(snap(custody),aCustody);cases++;
// A competing branch can publish using the older valid anchor because SC-004
// does not consult the highwater. The retained latest checkpoint detects divergence.
const b=prepare(2,'B',c1);eq(commit(b).status,0);transitions++;
const cb=checkpoint('cb',c1.pin);eq(ca.pin===cb.pin,false);eq(history(ca).status,1);eq(history(cb).status,0);eq(advance(c1,cb).status,1);eq(snap(custody),aCustody);cases++;
// Restore highwater too: a coordinated local replacement admits the competing branch.
restore(custody,oldCustody);eq(advance(c1,cb).status,0);eq(fs.readFileSync(high,'utf8'),hw(2,cb));eq(history(ca).status,1);eq(history(cb).status,0);cases++;
// Restore old prepared snapshot and old custody: old reservation revives.
restore(root,a.prepared);restore(custody,oldCustody);eq(commit(a).status,0);transitions++;eq(snap(root),aRoot);eq(advance(c1,ca).status,0);eq(snap(custody),aCustody);eq(history(ca).status,0);eq(history(cb).status,1);cases++;
for(const c of [genesis,c1,ca,cb])eq(fs.readFileSync(c.file,'utf8'),c.env);
for(const x of [first,a,b])eq(fs.readFileSync(x.out,'utf8'),x.env);
}
console.log(JSON.stringify({checks,cases,transitions,histories:8,scope:'integrated anchored publication, historical verification and local highwater; fixed later checkpoint detects restored or competing history; SC-004 ignores highwater; coordinated restoration revives local advancement and reservation; synthetic fixtures only; independent custody and legacy closure unqualified',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
