'use strict';
// ST-007 test-only composition; no production enforcement. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'st007-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
try{
 for(let t=0;t<8;t++){
 let root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,sf=path.join(root,'state');fs.writeFileSync(sf,state);
 for(let seq=1;seq<=4;seq++){
 let sp=pin('PHOTON16-ST002-STATE',state),nonce=hash('nonce'+t+'-'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),oldfile=path.join(base,'old'),intentfile=path.join(base,'intent'),ip=path.join(root,'intent.pending'),ev=path.join(root,'observation-'+String(seq).padStart(20,'0')),used=path.join(root,'used-'+nonce);
 fs.writeFileSync(file,batch);fs.writeFileSync(oldfile,state);
 eq(run('st001_batch',file,prev,nonce,seq-1,bp).status,0);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 let intent=fs.readFileSync(ip,'utf8'),p=pin('PHOTON16-ST002-INTENT',intent);fs.writeFileSync(intentfile,intent);
 let classify=()=>run('st004_inspect',root,oldfile,intentfile,sp,p),commit=(s=sp,i=p,n=nonce)=>run('st003_commit',root,s,i,n);
 eq(classify().stdout.includes('CLASSIFICATION PREPARED '),true);
 let retained=fs.readdirSync(root).filter(n=>n!=='intent.pending').reduce((s,n)=>s+fs.statSync(path.join(root,n)).size,0),size=Buffer.byteLength(intent);
 eq(run('st005_retention',retained,size,seq-1,size).stdout.includes('ADMIT_CANDIDATE'),true);
 eq(run('st005_retention',1048576,size,seq-1,size).stdout.startsWith('HOLD 0'),true);
 eq(run('st005_retention',retained,size,1024,size).stdout.startsWith('HOLD 0'),true);
 eq(commit(hash('wrong')).status,1);
 let changed=intent.replace('unavailable','invalid');fs.writeFileSync(ip,changed);eq(commit().status,1);eq(classify().stdout.includes('CLASSIFICATION CONTRADICTORY '),true);fs.writeFileSync(ip,intent);
 fs.writeFileSync(ev,intent);eq(classify().stdout.includes('CLASSIFICATION EVIDENCE_RETAINED '),true);eq(commit().status,1);eq(fs.readFileSync(sf,'utf8'),state);fs.unlinkSync(ev);
 // Advisory denial is deliberately not consumed by the existing commit CLI.
 eq(commit().status,0);
 let next='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';
 eq(fs.readFileSync(sf,'utf8'),next);eq(fs.readFileSync(ev,'utf8'),intent);eq(fs.existsSync(used),true);eq(classify().stdout.includes('CLASSIFICATION COMMITTED '),true);eq(commit().status,1);
 eq(fs.readFileSync(ev,'utf8'),intent);state=next;prev=bp;cases++;
 }
 }
 console.log(JSON.stringify({checks,cases,histories:8,scope:'test-only sequential native composition; advisory capacity denial does not prevent direct commit; synthetic interruption, fixed intent corruption denial; fixture removal is test-only; no physical enforcement, atomic multi-file recovery or independent custody',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}
