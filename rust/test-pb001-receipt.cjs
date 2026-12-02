'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pb001-')),file=path.join(dir,'receipt'),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-PB001-PUBLICATION\0'+s),zero='0'.repeat(64),env=a=>['PB001-PUBLICATION-V1',...a,''].join('\n');
try{for(let t=0;t<8;t++){let prev=zero;for(let n=1;n<=4;n++){
const fields=['custody-'+t,String(n),...[0,1,2,3,4,5].map(i=>hash(t+':'+n+':'+i)),prev],s=env(fields),p=pin(s);
function trial(b,a,q,ok){fs.writeFileSync(file,b);const r=spawnSync(bin,[file,...a,q],{encoding:'utf8'});eq(r.status,ok?0:1);eq(fs.readFileSync(file,'utf8'),b);if(ok){eq(r.stdout,'PUBLICATION_RECEIPT_MATCH '+a[1]+' '+q+' CONSUMPTION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');accepted++;}cases++;}
trial(s,fields,p,true);
for(let i=0;i<10;i++){let a=s.split('\n');a[i]+=' ';let b=a.join('\n');trial(b,fields,pin(b),false);}
for(let i=0;i<9;i++){let a=fields.slice();a[i]=i===0?'other':i===1?'99':hash('wrong'+i);trial(s,a,p,false);}
for(let i=2;i<8;i++){let a=fields.slice();a[i]=zero;trial(env(a),a,pin(env(a)),false);}
for(const v of ['0','01','18446744073709551616']){let a=fields.slice();a[1]=v;trial(env(a),a,pin(env(a)),false);}
let a=fields.slice();a[8]=n===1?hash('bad-genesis'):zero;trial(env(a),a,pin(env(a)),false);
trial(s,fields,hash('wrong-pin'),false);trial(s.trimEnd(),fields,pin(s.trimEnd()),false);
a=fields.slice();a[4]=hash('replacement'+t+':'+n);trial(env(a),a,p,false);trial(env(a),a,pin(env(a)),true);
// Structural comparison is repeatable, not consumption.
trial(s,fields,p,true);prev=p;
}}}finally{fs.rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,histories:8,scope:'canonical publication receipt and fixed caller pin; repeat comparison and coordinated repinning accepted; no persistent consumption, predecessor existence, authentication or independent custody',authority:'HOLD'}));
