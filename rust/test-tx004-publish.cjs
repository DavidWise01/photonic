'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'tx004-')),bins=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let t=0;t<16;t++){const root=path.join(base,String(t));fs.mkdirSync(root);for(const d of ['transactions','publications'])fs.mkdirSync(path.join(root,d));const keys=Array.from({length:3},()=>crypto.generateKeyPairSync('ed25519')),pub=keys.map((k,i)=>{const p=path.join(root,'key'+i);fs.writeFileSync(p,k.publicKey.export({type:'spki',format:'pem'}));return p});const roles=['archive','runtime','custody'];
const append=(line)=>spawnSync(path.join(bins,'tx001_journal'),[root,'append'],{input:line,encoding:'utf8'});
const sign=(n,head,duplicate=false)=>roles.flatMap((role,i)=>{const k=duplicate&&i===2?0:i,d=path.join(root,'w'+i);fs.mkdirSync(d,{recursive:true});const p=Buffer.from('PHOTON16-CC005-V1\nid=w'+i+'\nrole='+role+'\narchive=alpha\nepoch=1\nrecords='+n+'\nhead='+head+'\n');fs.writeFileSync(path.join(d,'checkpoint'),p);fs.writeFileSync(path.join(d,'signature'),crypto.sign(null,p,keys[k].privateKey));return ['w'+i,pub[k],d]});
const publish=args=>spawnSync(path.join(bins,'tx004_publish'),[root,'alpha',...args],{encoding:'utf8'});
let r=append('1 A 1 1 0 1 256\n');eq(r.status,0);let head=r.stdout.trim().split(' ')[4],args=sign(1,head);eq(publish(args).status,0);eq(publish(args).status,1);
const p=path.join(root,'publications','pub-00000000000000000001'),old=fs.readFileSync(p,'utf8');
r=append('2 C 1 1 0 1 0\n');eq(r.status,0);head=r.stdout.trim().split(' ')[4];eq(publish(args).status,1);eq(publish(sign(2,head,true)).status,1);eq(publish(sign(2,'b'.repeat(64))).status,1);eq(publish(sign(2,head)).status,0);eq(fs.readFileSync(p,'utf8'),old);
fs.writeFileSync(p,'corrupt');eq(publish(sign(2,head)).status,1);fs.writeFileSync(p,old);
fs.unlinkSync(path.join(root,'transactions','tx-00000000000000000002'));eq(publish(sign(1,old.trim().split(' ')[4])).status,1);eq(fs.readdirSync(path.join(root,'publications')).length,2);
}console.log(JSON.stringify({histories:16,checks,scope:'local append-only publication receipts; supplied witness roster; no independent custody or atomic external publication',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
