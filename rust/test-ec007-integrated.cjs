'use strict';
// EC-007 test-only composition of existing native verifiers. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ec007-')),bins=path.resolve(process.argv[2]);let checks=0,attempts=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=b=>crypto.createHash('sha256').update(b).digest('hex'),pin=b=>hash(Buffer.concat([Buffer.from('PHOTON16-EC001-RECEIPT\0'),Buffer.from(b)])),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'});
function provision(t,branch){let archive='archive-'+t,seq=16,anchor=hash('anchor-'+t+'-'+branch),roster=hash('roster-'+t+'-'+branch),nonce=hash('nonce-'+t),issued=1700000000+t*100,text=['PHOTON16-EC001-V1',archive,seq,anchor,roster,nonce,issued,''].join('\n'),p=pin(text),w=[];
for(let i=0;i<3;i++){let d=path.join(base,t+'-'+branch+'-'+i);fs.mkdirSync(d);let f=path.join(d,'receipt'),k=path.join(d,'key'),s=path.join(d,'signature'),pair=crypto.generateKeyPairSync('ed25519'),der=pair.publicKey.export({type:'spki',format:'der'});fs.writeFileSync(f,text);fs.writeFileSync(k,der);fs.writeFileSync(s,crypto.sign(null,Buffer.concat([Buffer.from('PHOTON16-EC002-ISSUER\0'),Buffer.from(text)]),pair.privateKey));fs.writeFileSync(path.join(d,'clock.floor'),issued+'\n');w.push({d,f,k,s,kp:hash(der)});}
return {archive,seq,anchor,roster,nonce,issued,p,w};}
function ref(x){return {archive:x.archive,seq:x.seq,anchor:x.anchor,roster:x.roster,nonce:x.nonce,p:x.p,keys:x.w.map(y=>y.kp)}}
function observe(x,r,i,now){attempts++;let w=x.w[i],a=run('ec004_acquire','source-'+i,w.f,r.p);eq(a.status,0);if(a.stdout.includes(' UNAVAILABLE '))return 'unavailable';if(!a.stdout.includes(' ACQUIRED_MATCH '))return 'invalid';
if(run('ec001_receipt',w.f,r.archive,r.seq,r.anchor,r.roster,r.nonce,r.p).status!==0)return 'invalid';
if(run('ec002_issuer',w.f,w.k,w.s,r.keys[i],r.p).status!==0)return 'invalid';
if(run('ec003_freshness',w.d,w.f,r.p,r.nonce,now,60).status!==0)return 'invalid';return r.p;}
function reconcile(w){let r=run('ec005_reconcile',...w);eq(r.status,0);return r.stdout;}
function reset(x){for(let w of x.w){let u=path.join(w.d,'used-'+x.nonce);if(fs.existsSync(u))fs.unlinkSync(u);fs.writeFileSync(path.join(w.d,'clock.floor'),x.issued+'\n');}}
try{for(let t=0;t<8;t++){let x=provision(t,'original'),y=provision(t,'replacement'),r=ref(x),s=ref(y),now=x.issued+30;eq(r.p===s.p,false);eq(new Set(r.keys).size,3);
let first=x.w.map((_,i)=>observe(x,r,i,now));eq(first.every(v=>v===r.p),true);eq(reconcile(first).includes('CONFLICT 0 UNANIMOUS 1'),true);
let replay=x.w.map((_,i)=>observe(x,r,i,now));eq(replay.every(v=>v==='invalid'),true);eq(reconcile(replay).includes('INVALID 7 MATCHED 0'),true);
let replaced=y.w.map((_,i)=>observe(y,r,i,now));eq(replaced.every(v=>v==='invalid'),true);eq(reconcile(replaced).includes('INVALID 7 MATCHED 0'),true);
let partial=y.w.map((_,i)=>observe(y,{...s,keys:r.keys},i,now));eq(partial.every(v=>v==='invalid'),true);
let coordinated=y.w.map((_,i)=>observe(y,s,i,now));eq(coordinated.every(v=>v===s.p),true);eq(reconcile(coordinated).includes('UNANIMOUS 1'),true);
eq(reconcile([first[0],first[1],coordinated[2]]).includes('CONFLICT 1 UNANIMOUS 0'),true);
reset(x);let f=x.w[2].f;fs.renameSync(f,f+'.absent');let missing=x.w.map((_,i)=>observe(x,r,i,now));eq(missing[2],'unavailable');eq(reconcile(missing).includes('UNAVAILABLE 4 INVALID 0 MATCHED 3 CONFLICT 0 UNANIMOUS 0'),true);fs.renameSync(f+'.absent',f);
reset(x);let expired=x.w.map((_,i)=>observe(x,r,i,x.issued+61));eq(expired.every(v=>v==='invalid'),true);eq(reconcile(expired).includes('INVALID 7 MATCHED 0'),true);
let rolled=x.w.map((_,i)=>observe(x,r,i,now));eq(rolled.every(v=>v===r.p),true);eq(reconcile(rolled).includes('UNANIMOUS 1'),true);
}}
console.log(JSON.stringify({checks,histories:8,attempts,scope:'test-only sequential native composition, local synthetic sources, per-witness consumption state; fixed pins reject replacement, coordinated repinning and local rollback pass; mixed authenticated commitments preserved; no atomic multi-witness transaction, remote acquisition, independent custody or trusted clock',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
