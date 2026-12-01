'use strict';
// WC-005 exhaustive signed observation combinations. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'wc005-')),bin=path.resolve(process.argv[2]);let checks=0,cases=0,conflicts=0,unanimous=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,hash(fs.readFileSync(path.join(d,n)))]));
try{for(let t=0;t<8;t++){
 const dirs=[0,1,2].map(i=>path.join(base,'w-'+t+'-'+i));for(const d of dirs)fs.mkdirSync(d);
 const keys=dirs.map(()=>crypto.generateKeyPairSync('ed25519')),der=keys.map(k=>k.publicKey.export({type:'spki',format:'der'})),pins=der.map(hash);
 const cp=hash('cp'+t),ep=hash('envelope'+t),other=hash('other'+t),old=hash('old'+t);
 const variants=[null,null,[2,cp,ep],[2,other,ep],[1,old,ep],[2,cp,other]];
 function provision(i,v){const d=dirs[i];for(const n of fs.readdirSync(d))fs.unlinkSync(path.join(d,n));if(v===0)return;
 const claim=variants[v]||variants[2],m=Buffer.from(['WC005-OBSERVATION-V1','W'+(i+1),...claim,''].join('\n'));
 fs.writeFileSync(path.join(d,'claim'),m);fs.writeFileSync(path.join(d,'key.der'),der[i]);fs.writeFileSync(path.join(d,'signature'),v===1?Buffer.alloc(64):crypto.sign(null,m,keys[i].privateKey));
 }
 for(let a=0;a<6;a++)for(let b=0;b<6;b++)for(let c=0;c<6;c++){
 const v=[a,b,c];v.forEach((x,i)=>provision(i,x));const before=dirs.map(snap);
 const mask=f=>v.reduce((m,x,i)=>m+(f(x)?2**i:0),0),u=mask(x=>x===0),iv=mask(x=>x===1),auth=mask(x=>x>=2),match=mask(x=>x===2);
 const conflict=new Set(v.filter(x=>x>=2)).size>1;
 for(const high of [1,2]){
 const uni=match===7&&high===2,cls=conflict?'AUTHENTICATED_CONFLICT':high!==2?'LOCAL_POINTER_MISMATCH':u||iv?'INCOMPLETE_EVIDENCE':uni?'UNANIMOUS_MATCH':'AUTHENTICATED_DIVERGENCE';
 const args=['2',String(high),cp,ep,...dirs.flatMap((d,i)=>[d,pins[i]])],r=spawnSync(bin,args,{encoding:'utf8'});
 eq(r.status,0);eq(r.stdout,'RECONCILIATION '+cls+' UNAVAILABLE '+u+' INVALID '+iv+' AUTHENTICATED '+auth+' MATCHED '+match+' CONFLICT '+Number(conflict)+' UNANIMOUS '+Number(uni)+' OBSERVATION_ONLY AUTHORITY_HOLD\n');eq(dirs.map(snap),before);
 cases++;if(conflict)conflicts++;if(uni)unanimous++;
 }
 }
}}
finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,conflicts,unanimous,histories:8,scope:'fresh signed WC005 observation statements, fixed distinct key pins, all six witness states and both local pointer states; caller supplied local reference, no WC004 proof replay, no atomic acquisition or freshness challenge, no independent custody or recovery authority',authority:'HOLD'}));
