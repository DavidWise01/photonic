'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ea002-')),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),zero='0'.repeat(64);
try{for(let t=0;t<8;t++){
const keys=[0,1].map(()=>crypto.generateKeyPairSync('ed25519')),ders=keys.map(k=>k.publicKey.export({type:'spki',format:'der'})),pins=ders.map(hash);
const d='custody-'+t,n='2',cp=hash('cp'+t),w=hash('w'+t),prev=hash('prev'+t),q=hash('challenge'+t),anchor=['EA001-ANCHOR-V1',d,n,cp,w,prev,''].join('\n'),ap=pin('PHOTON16-EA001-ANCHOR',anchor);
const receipt=(a,challenge,k)=>['EA002-ACQUISITION-V1',d,n,pin('PHOTON16-EA001-ANCHOR',a),hash(a),challenge,pins[k],''].join('\n'),rp=r=>pin('PHOTON16-EA002-RECEIPT',r),sign=(r,k)=>crypto.sign(null,Buffer.from('PHOTON16-EA002-SIGNATURE-V1\n'+rp(r)+'\n'),keys[k].privateKey);
const r=receipt(anchor,q,0),sig=sign(r,0);
const files=['anchor','receipt','key','signature'].map(n=>path.join(dir,n));
function trial(a,b,k,s,opts,ok){const values=[Buffer.from(a),Buffer.from(b),k,s];files.forEach((f,i)=>fs.writeFileSync(f,values[i]));const args=[files[0],d,n,cp,w,prev,ap,files[1],q,files[2],pins[0],files[3],rp(r)];for(const [i,v] of Object.entries(opts))args[Number(i)]=v;
const z=spawnSync(bin,args,{encoding:'utf8'});eq(z.status,ok?0:1);files.forEach((f,i)=>eq(fs.readFileSync(f),values[i]));if(ok){eq(z.stdout,'ACQUISITION_RECEIPT_MATCH '+n+' '+args[12]+' ANCHOR '+args[6]+' KEY '+args[10]+' TRANSPORT_UNVERIFIED FRESHNESS_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');accepted++;}cases++;}
trial(anchor,r,ders[0],sig,{},true);
for(let i=0;i<7;i++){const a=r.split('\n');a[i]+=' ';const b=a.join('\n');trial(anchor,b,ders[0],sign(b,0),{12:rp(b)},false);}
const altered=Buffer.from(sig);altered[0]^=1;trial(anchor,r,ders[0],altered,{},false);trial(anchor,r,ders[0],sig.subarray(0,63),{},false);
trial(anchor,r,ders[1],sign(r,1),{},false);trial(anchor,r,ders[0],sig,{10:pins[1]},false);trial(anchor,r,ders[0],sig,{12:hash('bad')},false);
trial(anchor,r,ders[0],sig,{8:hash('bad')},false);
const changedQ=hash('new-q'+t),rq=receipt(anchor,changedQ,0);trial(anchor,rq,ders[0],sig,{8:changedQ,12:rp(rq)},false);trial(anchor,rq,ders[0],sign(rq,0),{8:changedQ,12:rp(rq)},true);
const rk=receipt(anchor,q,1);trial(anchor,rk,ders[1],sign(rk,1),{12:rp(rk)},false);trial(anchor,rk,ders[1],sign(rk,1),{10:pins[1],12:rp(rk)},true);
const ra=anchor.replace(cp,hash('replacement'+t)),rr=receipt(ra,q,0);trial(ra,rr,ders[0],sign(rr,0),{12:rp(rr)},false);trial(ra,rr,ders[0],sign(rr,0),{3:hash('replacement'+t),6:pin('PHOTON16-EA001-ANCHOR',ra),12:rp(rr)},true);
const rz=receipt(anchor,zero,0);trial(anchor,rz,ders[0],sign(rz,0),{8:zero,12:rp(rz)},false);
}}finally{fs.rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,histories:8,scope:'exact anchor bytes and signed canonical receipt, fixed challenge and Ed25519 key pin; coordinated repinning can pass; no remote transport, freshness state or independent custody',authority:'HOLD'}));
