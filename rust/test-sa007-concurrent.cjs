'use strict';
// SA-007 process contention across one cooperative lock, isolated fixtures. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawn,spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa007-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,attempts=0,winners=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const race=(root,out,rp)=>new Promise((resolve,reject)=>{let p=spawn(path.join(bins,'sa003_commit'),[root,out,rp],{stdio:['ignore','pipe','pipe']});let stdout='',stderr='';p.stdout.on('data',x=>stdout+=x);p.stderr.on('data',x=>stderr+=x);p.on('error',reject);p.on('close',(status,signal)=>resolve({status,signal,stdout,stderr}));});
const snapshot=root=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]));
(async()=>{try{
for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero;fs.writeFileSync(path.join(root,'state'),state);
 for(let seq=1;seq<=4;seq++){
 const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'batch'),oldfile=path.join(base,'old'),intentfile=path.join(base,'intent'),out=path.join(base,'reservation-'+t+'-'+seq);
 fs.writeFileSync(file,batch);fs.writeFileSync(oldfile,state);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);
 const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent);fs.writeFileSync(intentfile,intent);
 let r=run('sa001_inventory',root);eq(r.status,0);let [,retained,staged,n,st,v]=r.stdout.trim().split(' ');eq(st,sp);eq(n,String(seq-1));
 eq(run('sa002_reservation','issue',root,out,sp,v,ip).status,0);
 const env=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',env),peak=Number(retained)+2*Number(staged)+201;
 const classify=()=>run('sa006_reconcile',root,oldfile,intentfile,out,sp,ip,v,rp);
 let before=snapshot(root);eq(classify().stdout.includes('RESERVATION_CLASSIFICATION PREPARED '),true);eq(snapshot(root),before);
 eq(run('sa003_commit',root,out,hash('wrong')).status,1);eq(snapshot(root),before);
 const oldNames=fs.readdirSync(root).filter(n=>n.startsWith('observation-')||n.startsWith('used-')).sort(),oldDigest=hash(oldNames.map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n'));
 const results=await Promise.all(Array.from({length:4},()=>race(root,out,rp)));attempts+=results.length;
 const success=results.filter(x=>x.status===0);winners+=success.length;
 eq(success.length,1);eq(results.filter(x=>x.status===1).length,3);eq(results.every(x=>x.signal===null),true);
 const next='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';
 eq(success[0].stdout,'GUARDED_COMMIT '+seq+' '+pin('PHOTON16-ST002-STATE',next)+' RESERVATION '+rp+' PEAK '+peak+' RECOVERY_UNVERIFIED AUTHORITY_HOLD\n');
 eq(fs.readFileSync(path.join(root,'state'),'utf8'),next);
 eq(fs.readFileSync(path.join(root,'observation-'+String(seq).padStart(20,'0')),'utf8'),intent);
 eq(fs.readFileSync(path.join(root,'used-'+nonce),'utf8'),'ST003-USED-V1\n'+seq+'\n'+ip+'\n');
 eq(fs.existsSync(path.join(root,'intent.pending')),false);eq(fs.existsSync(path.join(root,'state.pending')),false);
 eq(hash(oldNames.map(n=>n+' '+hash(fs.readFileSync(path.join(root,n)))).join('\n')),oldDigest);
 eq(fs.readdirSync(root).filter(n=>n.startsWith('observation-')).length,seq);
 eq(fs.readdirSync(root).filter(n=>n.startsWith('used-')).length,seq);
 before=snapshot(root);eq(classify().stdout.includes('RESERVATION_CLASSIFICATION COMMITTED '),true);eq(snapshot(root),before);
 eq(run('sa003_commit',root,out,rp).status,1);eq(snapshot(root),before);
 r=run('sa001_inventory',root);eq(r.status,0);eq(r.stdout.trim().split(' ')[3],String(seq));
 eq(fs.readFileSync(out,'utf8'),env);state=next;prev=bp;cases++;
 }
}
console.log(JSON.stringify({checks,cases,histories:8,attempts,winners,scope:'four asynchronously launched native processes per reservation; exactly one successful publication required; cooperative local lock, no guaranteed simultaneous lock acquisition, legacy bypass remains, no hostile filesystem, physical quota or power-loss recovery',authority:'HOLD'}));
}finally{fs.rmSync(base,{recursive:true,force:true})}})().catch(e=>{console.error(e);process.exitCode=1});
