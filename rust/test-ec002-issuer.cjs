'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ec002-')),bins=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++},hash=b=>crypto.createHash('sha256').update(b).digest('hex'),pin=s=>hash(Buffer.concat([Buffer.from('PHOTON16-EC001-RECEIPT\0'),Buffer.from(s)])),run=(b,...args)=>spawnSync(path.join(bins,b),args.map(String),{encoding:'utf8'});
try{for(let t=0;t<8;t++){const keys=crypto.generateKeyPairSync('ed25519'),replacement=crypto.generateKeyPairSync('ed25519'),f=path.join(base,'receipt'),k=path.join(base,'key'),s=path.join(base,'signature');const provision=(pair,text,domain='PHOTON16-EC002-ISSUER\0')=>{let der=pair.publicKey.export({type:'spki',format:'der'});fs.writeFileSync(k,der);fs.writeFileSync(s,crypto.sign(null,Buffer.concat([Buffer.from(domain),Buffer.from(text)]),pair.privateKey));return hash(der)};
for(let e=1;e<=4;e++){let archive='archive-'+t,seq=e*4,anchor=hash('anchor'+t+'-'+e),roster=hash('roster'+t),nonce=hash('nonce'+t+'-'+e),issued=1700000000+e,text=['PHOTON16-EC001-V1',archive,seq,anchor,roster,nonce,issued,''].join('\n');fs.writeFileSync(f,text);let kp=provision(keys,text),rp=pin(text),verify=(key=kp,receipt=rp)=>run('ec002_issuer',f,k,s,key,receipt);
eq(run('ec001_receipt',f,archive,seq,anchor,roster,nonce,rp).status,0);let valid=verify();eq(valid.status,0);eq(valid.stdout.includes('CUSTODY_INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD'),true);
eq(verify('0'.repeat(64)).status,1);eq(verify(kp,'0'.repeat(64)).status,1);
let sig=fs.readFileSync(s);sig[0]^=1;fs.writeFileSync(s,sig);eq(verify().status,1);provision(keys,text,'WRONG-DOMAIN\0');eq(verify().status,1);provision(keys,text);
let changed=text.replace(String(issued),String(issued+100));fs.writeFileSync(f,changed);eq(verify().status,1);eq(verify(kp,pin(changed)).status,1);
let newKey=provision(replacement,changed);eq(verify(kp,pin(changed)).status,1);eq(verify(newKey,pin(changed)).status,0);
fs.writeFileSync(f,text);provision(keys,text);eq(verify().status,0);
let malformed='not-a-canonical-receipt';fs.writeFileSync(f,malformed);provision(keys,malformed);eq(verify(kp,pin(malformed)).status,0);eq(run('ec001_receipt',f,archive,seq,anchor,roster,nonce,pin(malformed)).status,1);
}}
console.log(JSON.stringify({checks,histories:8,receipts:32,scope:'pinned issuer Ed25519 signature over exact domain-separated receipt bytes; EC001 semantic validation separate; coordinated issuer and receipt repinning can pass; no independent custody or trusted time',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
