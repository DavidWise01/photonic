'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'cc005-')),bin=path.resolve(process.argv[2]),roles=['archive','runtime','custody'],head='a'.repeat(64);let checks=0;
const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let i=0;i<32;i++){const dir=path.join(root,String(i));fs.mkdirSync(dir);const keys=roles.map(()=>crypto.generateKeyPairSync('ed25519'));const args=[];
function witness(j,id,key,role=roles[j],h=head){const d=path.join(dir,'w'+j);fs.mkdirSync(d,{recursive:true});const pub=path.join(dir,'key'+j+'.pem');fs.writeFileSync(pub,key.publicKey.export({type:'spki',format:'pem'}));const p=Buffer.from('PHOTON16-CC005-V1\nid='+id+'\nrole='+role+'\narchive=alpha\nepoch=2\nrecords=8\nhead='+h+'\n');fs.writeFileSync(path.join(d,'checkpoint'),p);fs.writeFileSync(path.join(d,'signature'),crypto.sign(null,p,key.privateKey));return [id,pub,d];}
for(let j=0;j<3;j++)args.push(...witness(j,'w'+j,keys[j]));
const run=(a=args)=>spawnSync(bin,['alpha','2','8',head,...a],{encoding:'utf8'});
let r=run();eq(r.status,0);eq(r.stdout.trim(),'THREE_DISTINCT_KEYS SIGNATURES_VALID INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD');
args.splice(6,3,...witness(2,'w2',keys[0]));eq(run().status,1);
args.splice(6,3,...witness(2,'w0',keys[2]));eq(run().status,1);
args.splice(6,3,...witness(2,'w2',keys[2],'runtime'));eq(run().status,1);
args.splice(6,3,...witness(2,'w2',keys[2],'custody','b'.repeat(64)));eq(run().status,1);
args.splice(6,3,...witness(2,'w2',keys[2]));const sig=path.join(args[8],'signature'),s=fs.readFileSync(sig);s[0]^=1;fs.writeFileSync(sig,s);eq(run().status,1);fs.unlinkSync(sig);eq(run().status,1);
args.splice(6,3,...witness(2,'w2',keys[2]));eq(run().status,0);
}console.log(JSON.stringify({histories:32,checks,scope:'ephemeral distinct Ed25519 keys; supplied roster; no independent custody',authority:'HOLD'}));}finally{fs.rmSync(root,{recursive:true,force:true})}
