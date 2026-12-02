'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'pb002-')),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-PB001-PUBLICATION\0'+s),zero='0'.repeat(64),env=a=>['PB001-PUBLICATION-V1',...a,''].join('\n');
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,hash(fs.readFileSync(path.join(d,n)))]));
try{for(let t=0;t<8;t++){const root=path.join(base,'root'+t);fs.mkdirSync(root);fs.writeFileSync(path.join(root,'custody.lock'),'');let prev=zero;
for(let n=1;n<=4;n++){const d='custody-'+t,fields=[d,String(n),...[0,1,2,3,4,5].map(i=>hash(t+':'+n+':'+i)),prev],s=env(fields),p=pin(s),q=hash('challenge'+t+':'+n),kp=hash('key'+t),time=n*1000,suffix=String(n).padStart(20,'0'),file=path.join(base,'receipt');
const high=path.join(root,'highwater'),ac=path.join(root,'accepted-'+suffix),used=path.join(root,'used-'+q),reservation=path.join(root,'publication-reserved-'+suffix);
fs.writeFileSync(file,s);fs.writeFileSync(high,['EA003-HIGHWATER-V1',d,kp,n,fields[2],time,''].join('\n'));fs.writeFileSync(ac,['EA003-ACCEPTED-V1',fields[2],fields[3],q,time,''].join('\n'));fs.writeFileSync(used,['EA003-CONSUMED-V1',q,fields[3],time,''].join('\n'));
const call=(a=fields,r=p)=>spawnSync(bin,[file,...a,r,root],{encoding:'utf8'});function deny(a=fields,r=p){const b=snap(root);eq(call(a,r).status,1);eq(snap(root),b);cases++;}
for(const f of [high,ac,used,...(n>1?[path.join(root,'publication-reserved-'+String(n-1).padStart(20,'0'))]:[])]){const old=fs.readFileSync(f);fs.writeFileSync(f,'corrupt');deny();fs.writeFileSync(f,old);}
for(const name of ['highwater.pending','publication-consumed-'+suffix]){const f=path.join(root,name);fs.writeFileSync(f,'conflict');deny();fs.unlinkSync(f);}
deny(fields,hash('wrong'));const before=snap(root);let r=call();eq(r.status,0);eq(r.stdout,'PUBLICATION_RESERVED '+n+' '+p+' ACQUISITION_RECORDS_MATCH PUBLICATION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');eq(fs.readFileSync(reservation,'utf8'),s);for(const [name,h] of Object.entries(before))eq(hash(fs.readFileSync(path.join(root,name))),h);accepted++;cases++;deny();
let alternate=fields.slice();alternate[4]=hash('competing'+t+':'+n);fs.writeFileSync(file,env(alternate));deny(alternate,pin(env(alternate)));prev=p;
}}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,histories:8,scope:'synthetic consumed acquisition records, canonical receipt, previous reservation pin, create-only one reservation per sequence; no authentication replay, actual publication, independent custody or crash recovery',authority:'HOLD'}));
