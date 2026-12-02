'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ea003-')),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),zero='0'.repeat(64);
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,fs.readFileSync(path.join(d,n)).toString('hex')]));
try{for(let t=0;t<8;t++){const root=path.join(base,'root'+t);fs.mkdirSync(root);fs.writeFileSync(path.join(root,'custody.lock'),'');const d='custody-'+t,k=crypto.generateKeyPairSync('ed25519'),der=k.publicKey.export({type:'spki',format:'der'}),kp=hash(der);let prev=zero,clock=0;
const h=path.join(root,'highwater'),hw=(n,p,c)=>['EA003-HIGHWATER-V1',d,kp,n,p,c,''].join('\n');fs.writeFileSync(h,hw(0,prev,clock));
for(let n=1;n<=4;n++){const start=n*1000,end=start+360,now=start+1,q=hash('q'+t+':'+n),cp=hash('cp'+n),w=hash('w'+n),a=['EA001-ANCHOR-V1',d,n,cp,w,prev,''].join('\n'),ap=pin('PHOTON16-EA001-ANCHOR',a),r=['EA002-ACQUISITION-V1',d,n,ap,hash(a),q,kp,''].join('\n'),rp=pin('PHOTON16-EA002-RECEIPT',r),sig=crypto.sign(null,Buffer.from('PHOTON16-EA002-SIGNATURE-V1\n'+rp+'\n'),k.privateKey);
const files=['anchor','receipt','key','sig'].map(x=>path.join(base,x));[a,r,der,sig].forEach((v,i)=>fs.writeFileSync(files[i],v));
const issued=path.join(root,'issued-'+q),issue=['EA003-CHALLENGE-V1',d,kp,n,prev,q,ap,start,end,''].join('\n');
const call=(time=now)=>spawnSync(bin,[files[0],d,n,cp,w,prev,ap,files[1],q,files[2],kp,files[3],rp,root,time].map(String),{encoding:'utf8'});
function deny(time=now){const before=snap(root);eq(call(time).status,1);eq(snap(root),before);cases++;}
deny();fs.writeFileSync(issued,issue,{flag:'wx'});deny(start-1);deny(end+1);deny('01');
fs.writeFileSync(issued,issue.replace(String(end),String(start+361)));deny();fs.writeFileSync(issued,issue);
fs.writeFileSync(h,hw(n,ap,clock));deny();fs.writeFileSync(h,hw(n-1,prev,clock));
for(const name of ['highwater.pending','used-'+q,'accepted-'+String(n).padStart(20,'0')]){const p=path.join(root,name);fs.writeFileSync(p,'conflict',{flag:'wx'});deny();fs.unlinkSync(p);}
fs.writeFileSync(files[3],Buffer.alloc(64));deny();fs.writeFileSync(files[3],sig);
eq(call(now).status,0);accepted++;cases++;eq(fs.readFileSync(h,'utf8'),hw(n,ap,now));eq(fs.readFileSync(issued,'utf8'),issue);eq(fs.existsSync(path.join(root,'highwater.pending')),false);eq(fs.readFileSync(path.join(root,'used-'+q),'utf8'),['EA003-CONSUMED-V1',q,rp,now,''].join('\n'));deny();prev=ap;clock=now;
}}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,histories:8,scope:'preprovisioned challenge issuance, caller clock, strict adjacent highwater, signed receipt and create-only consumption; no trusted time, remote acquisition, independent custody or crash recovery',authority:'HOLD'}));
