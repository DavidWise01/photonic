'use strict';
// WC-003 signed witness-specific local highwater qualification. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'wc003-')),bin=path.resolve(process.argv[2]);let checks=0,cases=0,advances=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-WC001-ENVELOPE\0'+s),zero='0'.repeat(64);
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,fs.readFileSync(path.join(d,n)).toString('hex')]));
const restore=(d,s)=>{for(const n of fs.readdirSync(d))if(n!=='custody.lock')fs.unlinkSync(path.join(d,n));for(const [n,v] of Object.entries(s))if(n!=='custody.lock')fs.writeFileSync(path.join(d,n),Buffer.from(v,'hex'));};
try{for(let t=0;t<8;t++){
 const dirs=[0,1,2].map(i=>path.join(base,'w-'+t+'-'+i));for(const d of dirs){fs.mkdirSync(d);fs.writeFileSync(path.join(d,'custody.lock'),'');}
 const keys=dirs.map(()=>crypto.generateKeyPairSync('ed25519')),der=keys.map(k=>k.publicKey.export({type:'spki',format:'der'})),pins=der.map(hash),labels=['domain-1','domain-2','domain-3'];
 let prev=hash('genesis'+t),ep=zero;
 const record=(i,n,cp,p)=>['WC003-HIGHWATER-V1','W'+(i+1),labels[i],pins[i],n,cp,p,''].join('\n');
 for(let i=0;i<3;i++)fs.writeFileSync(path.join(dirs[i],'highwater'),record(i,0,prev,ep));
 for(let n=1;n<=4;n++){
 const cp=hash('checkpoint'+t+':'+n),q=hash('challenge'+t+':'+n),env=['WC001-WITNESSES-V1',cp,prev,q,n,...labels.map((l,i)=>'W'+(i+1)+' '+l+' '+pins[i]+' '+hash('claim'+t+':'+n+':'+i)),''].join('\n'),np=pin(env),file=path.join(base,'envelope');fs.writeFileSync(file,env);
 const args=[file,cp,prev,q,String(n),np],sigfiles=[];
 for(let i=0;i<3;i++){const k=path.join(base,'key'+i),s=path.join(base,'sig'+i);fs.writeFileSync(k,der[i]);fs.writeFileSync(s,crypto.sign(null,Buffer.from('PHOTON16-WC002-SIGNATURE-V1\nW'+(i+1)+'\n'+np+'\n'),keys[i].privateKey));args.push(k,s,pins[i]);sigfiles.push(s);}
 const call=(ds=dirs)=>spawnSync(bin,[...args,...ds],{encoding:'utf8'}),before=dirs.map(snap);
 function deny(ds=dirs){const b=dirs.map(snap);eq(call(ds).status,1);eq(dirs.map(snap),b);cases++;}
 deny([dirs[0],dirs[0],dirs[2]]);
 for(let i=0;i<3;i++){
 const h=path.join(dirs[i],'highwater'),old=fs.readFileSync(h,'utf8');
 for(const bad of [record(i,n,prev,ep),record(i,n-1,hash('wrong'),ep),record(i,n-1,prev,hash('wrong-envelope')),old.replace(labels[i],'replacement')]){
 fs.writeFileSync(h,bad);deny();fs.writeFileSync(h,old);}
 const staged=path.join(dirs[i],'highwater.pending');fs.writeFileSync(staged,'interrupted');deny();fs.unlinkSync(staged);
 const receipt=path.join(dirs[i],'accepted-'+String(n).padStart(20,'0'));fs.writeFileSync(receipt,'conflict');deny();fs.unlinkSync(receipt);
 const sig=fs.readFileSync(sigfiles[i]);fs.writeFileSync(sigfiles[i],Buffer.alloc(64));deny();fs.writeFileSync(sigfiles[i],sig);
 }
 eq(dirs.map(snap),before);let r=call();eq(r.status,0);eq(r.stdout,'WITNESS_HIGHWATERS_ADVANCED '+n+' '+np+' WITNESSES 3 LOCAL_CUSTODY_ONLY RECOVERY_UNVERIFIED AUTHORITY_HOLD\n');advances++;
 for(let i=0;i<3;i++){const d=dirs[i],expected=record(i,n,cp,np);eq(fs.readFileSync(path.join(d,'highwater'),'utf8'),expected);eq(fs.readFileSync(path.join(d,'accepted-'+String(n).padStart(20,'0')),'utf8'),expected);eq(fs.existsSync(path.join(d,'highwater.pending')),false);for(const [name,bytes] of Object.entries(before[i]))if(name.startsWith('accepted-'))eq(fs.readFileSync(path.join(d,name)).toString('hex'),bytes);}
 const after=dirs.map(snap);deny();restore(dirs[0],before[0]);deny();restore(dirs[0],after[0]);
 // Coordinated local restoration revives an authenticated transition.
 for(let i=0;i<3;i++)restore(dirs[i],before[i]);eq(call().status,0);eq(dirs.map(snap),after);cases++;
 prev=cp;ep=np;
 }
}}
finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,advances,histories:8,scope:'all signatures verified under three ordered cooperative locks; strict next sequence, retained checkpoint and common previous envelope comparison, create-only receipts; coordinated local restoration revives advancement; no historical replay, independent custody or cross-directory crash atomicity',authority:'HOLD'}));
