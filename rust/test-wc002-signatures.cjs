'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'wc002-')),bin=path.resolve(process.argv[2]),file=path.join(dir,'envelope');let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-WC001-ENVELOPE\0'+s);
try{for(let t=0;t<8;t++){
 const cp=hash('cp'+t),prev=hash('prev'+t),q=hash('q'+t),n=String(t+1);
 const keys=Array.from({length:4},()=>crypto.generateKeyPairSync('ed25519'));
 const der=keys.map(k=>k.publicKey.export({type:'spki',format:'der'})),pins=der.map(hash);
 const envelope=ids=>['WC001-WITNESSES-V1',cp,prev,q,n,...ids.map((id,i)=>'W'+(i+1)+' domain-'+(i+1)+' '+pins[id]+' '+hash('claim'+i+t)),''].join('\n');
 const base=envelope([0,1,2]),ep=pin(base),msg=(i,p)=>Buffer.from('PHOTON16-WC002-SIGNATURE-V1\nW'+(i+1)+'\n'+p+'\n');
 const sign=(ids,p)=>ids.map((id,i)=>crypto.sign(null,msg(i,p),keys[id].privateKey));
 const sig=sign([0,1,2],ep);
 function trial(env,envpin,ds,ss,ps,ok){
 fs.writeFileSync(file,env);const args=[file,cp,prev,q,n,envpin];
 for(let i=0;i<3;i++){const k=path.join(dir,'key'+i),s=path.join(dir,'sig'+i);fs.writeFileSync(k,ds[i]);fs.writeFileSync(s,ss[i]);args.push(k,s,ps[i]);}
 const r=spawnSync(bin,args,{encoding:'utf8'});eq(r.status,ok?0:1);eq(fs.readFileSync(file,'utf8'),env);
 for(let i=0;i<3;i++){eq(fs.readFileSync(args[6+i*3]),ds[i]);eq(fs.readFileSync(args[7+i*3]),ss[i]);}
 if(ok){eq(r.stdout,'WITNESS_SIGNATURES_MATCH '+n+' '+envpin+' AUTHENTICATED_KEYS 3 CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');accepted++;}cases++;
 }
 const d=der.slice(0,3),p=pins.slice(0,3);trial(base,ep,d,sig,p,true);
 for(let i=0;i<3;i++){
 const wrong=sig.slice();wrong[i]=Buffer.from(wrong[i]);wrong[i][i]^=1;trial(base,ep,d,wrong,p,false);
 const swap=sig.slice();swap[i]=sig[(i+1)%3];trial(base,ep,d,swap,p,false);
 const short=sig.slice();short[i]=short[i].subarray(0,63);trial(base,ep,d,short,p,false);
 const wrongkey=d.slice();wrongkey[i]=der[3];trial(base,ep,wrongkey,sig,p,false);
 const wrongpin=p.slice();wrongpin[i]=pins[3];trial(base,ep,d,sig,wrongpin,false);
 const wrongposition=sig.slice();wrongposition[i]=crypto.sign(null,msg((i+1)%3,ep),keys[i].privateKey);trial(base,ep,d,wrongposition,p,false);
 }
 const repl=envelope([0,1,3]),rp=pin(repl),rd=[der[0],der[1],der[3]],rs=sign([0,1,3],rp),rps=[pins[0],pins[1],pins[3]];
 trial(repl,ep,rd,rs,rps,false);trial(repl,rp,rd,rs,p,false);trial(repl,rp,rd,rs,rps,true);
 const changed=base.replace(hash('claim0'+t),hash('replacement'+t));trial(changed,pin(changed),d,sig,p,false);
}}
finally{fs.rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,histories:8,scope:'three exact pinned Ed25519 DER public keys, full envelope hash and witness position signed; OpenSSL verification against Node generated signatures; coordinated repinning and resigning can pass; no independent custody or historical replay',authority:'HOLD'}));
