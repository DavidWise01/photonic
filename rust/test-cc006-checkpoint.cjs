'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'cc006-')),bin=path.resolve(process.argv[2]),chain=path.resolve(process.argv[3]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let i=0;i<16;i++){const root=path.join(base,String(i));fs.mkdirSync(root);for(const d of ['records','chain','signed'])fs.mkdirSync(path.join(root,d));const k=crypto.generateKeyPairSync('ed25519'),pub=path.join(root,'pub.pem'),priv=path.join(root,'priv.pem');fs.writeFileSync(pub,k.publicKey.export({type:'spki',format:'pem'}));fs.writeFileSync(priv,k.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
const rec=n=>path.join(root,'records','record-'+String(n).padStart(20,'0')),dig=n=>path.join(root,'chain','digest-'+String(n).padStart(20,'0'));let n=0,head='0'.repeat(64);
function append(e,kind){n++;const line=n+' '+kind+' '+e+' 1 0 1 '+(kind==='A'?13312:0)+'\n';fs.writeFileSync(rec(n),line);const next=crypto.createHash('sha256').update('PHOTON16-CC001-V1\0').update(head).update(line).digest('hex');fs.writeFileSync(dig(n),head+' '+next+'\n');head=next;}
for(let e=1;e<=8;e++)for(const kind of ['A','C','O','R'])append(e,kind);
const run=(op,end,archive='alpha')=>spawnSync(bin,[op,root,archive,pub,path.join(root,'signed'),String(end),...(op==='sign'?[priv]:[])],{encoding:'utf8'});
eq(run('sign',32).status,0);eq(run('resume',32).stdout.trim(),'RESUMED 32 0 8 '+head+' 0 AUTHORITY_HOLD');
for(const kind of ['A','C','O','R'])append(9,kind);
eq(run('resume',36).stdout.trim(),'RESUMED 36 0 9 '+head+' 4 AUTHORITY_HOLD');eq(spawnSync(chain,['verify',path.join(root,'records'),path.join(root,'chain')],{encoding:'utf8'}).stdout.trim(),'36 '+head);
eq(run('resume',31).status,1);eq(run('resume',36,'wrong').status,1);
const old=fs.readFileSync(rec(33));fs.writeFileSync(rec(33),'33 A 9 1 0 1 256\n');eq(run('resume',36).status,1);fs.writeFileSync(rec(33),old);
const oldPrefix=fs.readFileSync(rec(1));fs.writeFileSync(rec(1),'corrupt');eq(run('resume',36).status,0);eq(spawnSync(chain,['verify',path.join(root,'records'),path.join(root,'chain')]).status,1);fs.writeFileSync(rec(1),oldPrefix);
const p=path.join(root,'signed','checkpoint'),s=fs.readFileSync(p);fs.appendFileSync(p,'x');eq(run('resume',36).status,1);fs.writeFileSync(p,s);eq(run('sign',36).status,1);
}console.log(JSON.stringify({histories:16,prefixRecords:32,suffixRecords:4,checks,scope:'signed clean checkpoint; explicit target; prefix tampering only detected by full replay',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
