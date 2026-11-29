'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawn,spawnSync}=require('node:child_process'),{once}=require('node:events'),readline=require('node:readline');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'cc007-')),bins=path.resolve(process.argv[2]);let checks=0;
const eq=(a,b)=>{assert.equal(a,b);checks++};
const run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'});
const ok=(r)=>{assert.equal(r.status,0,r.stderr);return r.stdout.trim()};
(async()=>{try{for(let trial=0;trial<16;trial++){
 const root=path.join(base,String(trial));fs.mkdirSync(root);for(const d of ['records','chain','anchor','state'])fs.mkdirSync(path.join(root,d));
 const keys=Array.from({length:4},()=>crypto.generateKeyPairSync('ed25519'));const pub=keys.map((k,i)=>{const p=path.join(root,'pub'+i);fs.writeFileSync(p,k.publicKey.export({type:'spki',format:'pem'}));return p});const priv=path.join(root,'private');fs.writeFileSync(priv,keys[0].privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 const rec=n=>path.join(root,'records','record-'+String(n).padStart(20,'0')),dig=n=>path.join(root,'chain','digest-'+String(n).padStart(20,'0'));let n=0,head='0'.repeat(64);
 function append(e,kind){n++;const s=n+' '+kind+' '+e+' 1 0 1 '+(kind==='A'?13312:0)+'\n';fs.writeFileSync(rec(n),s,{flag:'wx'});const h=crypto.createHash('sha256').update('PHOTON16-CC001-V1\0').update(head).update(s).digest('hex');fs.writeFileSync(dig(n),head+' '+h+'\n',{flag:'wx'});head=h;}
 for(const kind of ['A','C','O','R'])append(1,kind);
 const anchor=path.join(root,'anchor'),state=path.join(root,'state'),anchorHead=head;
 const sign=()=>run('cc003_checkpoint','sign',root,'alpha',pub[0],anchor,priv);
 const resume=(end)=>run('cc006_checkpoint','resume',root,'alpha',pub[0],state,end);
 const high=()=>run('cc004_highwater',root,anchor,pub[0],'alpha',1,4,anchorHead);
 eq(sign().status,0);eq(run('cc006_checkpoint','sign',root,'alpha',pub[0],state,4,priv).status,0);
 eq(ok(high()),'Consistent CUSTODY_UNVERIFIED AUTHORITY_HOLD');
 for(const kind of ['A','C','O','R'])append(2,kind);
 eq(ok(high()),'ExtensionCandidate CUSTODY_UNVERIFIED AUTHORITY_HOLD');
 eq(ok(resume(8)),'RESUMED 8 0 2 '+head+' 4 AUTHORITY_HOLD');
 const roles=['archive','runtime','custody'],args=[];
 function witness(i,keyIndex,h){const d=path.join(root,'w'+i);fs.mkdirSync(d,{recursive:true});const p=Buffer.from('PHOTON16-CC005-V1\nid=w'+i+'\nrole='+roles[i]+'\narchive=alpha\nepoch=2\nrecords=8\nhead='+h+'\n');fs.writeFileSync(path.join(d,'checkpoint'),p);fs.writeFileSync(path.join(d,'signature'),crypto.sign(null,p,keys[keyIndex].privateKey));return ['w'+i,pub[keyIndex],d]}
 for(let i=0;i<3;i++)args.push(...witness(i,i+1,head));
 const adjudicate=()=>run('cc005_witness','alpha',2,8,head,...args);
 eq(adjudicate().status,0);args.splice(6,3,...witness(2,1,head));eq(adjudicate().status,1);args.splice(6,3,...witness(2,3,'b'.repeat(64)));eq(adjudicate().status,1);args.splice(6,3,...witness(2,3,head));eq(adjudicate().status,0);
 const owner=spawn(path.join(bins,'cc002_owner'),[root,'hold'],{stdio:['ignore','pipe','inherit']});const exited=once(owner,'exit');const rl=readline.createInterface({input:owner.stdout});
 try{const [line]=await once(rl,'line');eq(line,'LOCKED');eq(high().status,1);eq(resume(8).status,1);owner.kill('SIGKILL');await exited;}finally{rl.close();if(owner.exitCode===null&&owner.signalCode===null){owner.kill('SIGKILL');await exited;}}
 eq(high().status,0);
 const old=fs.readFileSync(rec(1));fs.writeFileSync(rec(1),'corrupt');eq(resume(8).status,0);eq(high().status,1);eq(run('cc001_chain','verify',path.join(root,'records'),path.join(root,'chain')).status,1);fs.writeFileSync(rec(1),old);
 const tail=fs.readFileSync(rec(5));fs.writeFileSync(rec(5),'5 A 2 1 0 1 256\n');eq(resume(8).status,1);fs.writeFileSync(rec(5),tail);
 // Coordinated truncation to a complete earlier valid prefix; signed highwater at 4 cannot detect loss of later unanchored history.
 for(let j=5;j<=8;j++){fs.unlinkSync(rec(j));fs.unlinkSync(dig(j));}
 eq(ok(high()),'Consistent CUSTODY_UNVERIFIED AUTHORITY_HOLD');eq(resume(8).status,1);
 eq(fs.existsSync(path.join(anchor,'signature')),true);
 }console.log(JSON.stringify({histories:16,checks,scope:'integrated CLI custody; actual SIGKILL; prefix audit and unanchored rollback limitations demonstrated',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}})().catch(e=>{console.error(e);process.exitCode=1});
