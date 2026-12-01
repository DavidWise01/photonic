'use strict';
// EC-001 synthetic receipt reference comparison. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ec001-')),bin=path.resolve(process.argv[2]);let checks=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-EC001-RECEIPT\0'+s);
try{for(let t=0;t<8;t++){for(let e=1;e<=4;e++){let archive='archive-'+t,seq=e*4,anchor=hash('anchor'+t+'-'+e),roster=hash('roster'+t),nonce=hash('nonce'+t+'-'+e),issued=1700000000+e,fields=['PHOTON16-EC001-V1',archive,String(seq),anchor,roster,nonce,String(issued),''],s=fields.join('\n'),file=path.join(base,'receipt'),p=pin(s);fs.writeFileSync(file,s);
let run=(a=archive,m=seq,h=anchor,r=roster,n=nonce,c=p)=>spawnSync(bin,[file,a,String(m),h,r,n,c],{encoding:'utf8'});
let x=run();eq(x.status,0);eq(x.stdout,'RECEIPT_MATCH '+archive+' '+seq+' '+p+' ISSUED '+issued+' FRESHNESS_UNVERIFIED PROVENANCE_UNVERIFIED AUTHORITY_HOLD\n');eq(run(archive,seq+4).status,1);eq(run('other').status,1);eq(run(archive,seq,hash('other')).status,1);eq(run(archive,seq,anchor,hash('other')).status,1);eq(run(archive,seq,anchor,roster,hash('other')).status,1);
for(const [i,v] of [[0,'wrong-domain'],[2,'0'+seq],[2,'0'],[2,'3'],[6,'0'],[6,'0'+issued],[7,'extra']]){let f=[...fields];f[i]=v;let z=f.join('\n');fs.writeFileSync(file,z);eq(run(archive,seq,anchor,roster,nonce,pin(z)).status,1);}
let replacement=[...fields];replacement[6]=String(issued+100);let z=replacement.join('\n');fs.writeFileSync(file,z);eq(run().status,1);eq(run(archive,seq,anchor,roster,nonce,pin(z)).status,0);
fs.writeFileSync(file,s);eq(fs.readFileSync(file,'utf8'),s);
}}
console.log(JSON.stringify({checks,histories:8,receipts:32,scope:'synthetic canonical receipt comparison; fixed reference detects replacement; coordinated repinning passes; timestamp and nonce are bound but no trusted clock, acquisition, signature provenance or replay consumption',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
