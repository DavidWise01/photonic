'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa006-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'});
try{for(let t=0;t<8;t++){
const root=path.join(base,String(t));fs.mkdirSync(root);const prev='0'.repeat(64),old='ST002-STATE-V1\n0\n'+prev+'\n',sp=pin('PHOTON16-ST002-STATE',old),nonce=hash('nonce'+t),batch=['PHOTON16-ST001-V1',prev,1,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),candidate=path.join(base,'batch'),oldfile=path.join(base,'old'),intentfile=path.join(base,'intent'),out=path.join(base,'reservation-'+t);
fs.writeFileSync(path.join(root,'state'),old);fs.writeFileSync(oldfile,old);fs.writeFileSync(candidate,batch);
eq(run('st002_prepare',root,candidate,sp,bp,nonce).status,0);
const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent);fs.writeFileSync(intentfile,intent);
let inv=run('sa001_inventory',root);eq(inv.status,0);let [,r,s,n,st,v]=inv.stdout.trim().split(' ');eq(st,sp);
eq(run('sa002_reservation','issue',root,out,sp,v,ip).status,0);
const env=fs.readFileSync(out,'utf8'),rp=pin('PHOTON16-SA002-RESERVATION',env),peak=Number(r)+2*Number(s)+201,next='ST002-STATE-V1\n1\n'+bp+'\n',marker='ST003-USED-V1\n1\n'+ip+'\n';
const names=['intent.pending','observation-00000000000000000001','used-'+nonce,'state.pending'],values=[intent,intent,marker,next],call=(p=rp)=>run('sa006_reconcile',root,oldfile,intentfile,out,sp,ip,v,p),snapshot=()=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,fs.readFileSync(path.join(root,n)).toString('hex')]));
for(let published=0;published<2;published++)for(let mask=0;mask<16;mask++){
fs.writeFileSync(path.join(root,'state'),published?next:old);names.forEach((n,i)=>{let p=path.join(root,n);if(fs.existsSync(p))fs.unlinkSync(p);if(mask&(1<<i))fs.writeFileSync(p,values[i]);});
const expected=(published?{6:'COMMITTED',7:'PUBLISHED_CLEANUP_PENDING'}:{0:'NOT_PREPARED',1:'PREPARED',3:'EVIDENCE_RETAINED',7:'CHALLENGE_CONSUMED',15:'SUCCESSOR_STAGED'})[mask]||'CONTRADICTORY',before=snapshot(),res=call();
eq(res.status,0);eq(res.stdout,'RESERVATION_CLASSIFICATION '+expected+' RESERVATION '+rp+' PEAK '+peak+' HISTORICAL_INVENTORY_UNVERIFIED OBSERVATION_ONLY AUTHORITY_HOLD\n');eq(snapshot(),before);cases++;
}
let before=snapshot();eq(call(hash('wrong')).status,1);eq(snapshot(),before);
fs.writeFileSync(out,env+'x');eq(call().status,1);eq(snapshot(),before);fs.writeFileSync(out,env);
let altered=env.replace(String(peak)+'\n','0\n');fs.writeFileSync(out,altered);eq(call(pin('PHOTON16-SA002-RESERVATION',altered)).status,1);eq(snapshot(),before);fs.writeFileSync(out,env);
eq(fs.readFileSync(out,'utf8'),env);
}console.log(JSON.stringify({checks,cases,histories:8,scope:'synthetic interruption matrix bound to exact reservation and supplied historical inventory pin; reservation arithmetic revalidated, historical inventory not reconstructed, observation only; no repair, physical reclamation or independent custody',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
