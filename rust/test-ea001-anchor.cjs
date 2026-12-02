'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ea001-')),file=path.join(dir,'anchor'),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-EA001-ANCHOR\0'+s),zero='0'.repeat(64);
try{for(let t=0;t<8;t++){
let prev=zero;
for(let n=1;n<=4;n++){
const d='custody-'+t,cp=hash('cp'+t+':'+n),w=hash('w'+t+':'+n),fields=[d,String(n),cp,w,prev],base=['EA001-ANCHOR-V1',...fields,''].join('\n'),p=pin(base);
function trial(s,args,fp,ok){fs.writeFileSync(file,s);const r=spawnSync(bin,[file,...args,fp],{encoding:'utf8'});eq(r.status,ok?0:1);eq(fs.readFileSync(file,'utf8'),s);if(ok){eq(r.stdout,'EXTERNAL_ANCHOR_MATCH '+args[1]+' '+fp+' SOURCE_DECLARED ACQUISITION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');accepted++;}cases++;}
trial(base,fields,p,true);
for(let i=0;i<6;i++){let a=base.split('\n');a[i]+=' ';trial(a.join('\n'),fields,pin(a.join('\n')),false);}
for(let i=0;i<5;i++){let a=fields.slice();a[i]=i===0?'other':i===1?'99':hash('wrong'+i);trial(base,a,p,false);}
trial(base,fields,hash('wrong-pin'),false);trial(base.trimEnd(),fields,pin(base.trimEnd()),false);
for(const v of ['0','01','18446744073709551616']){let a=fields.slice();a[1]=v;let s=['EA001-ANCHOR-V1',...a,''].join('\n');trial(s,a,pin(s),false);}
let a=fields.slice();a[4]=n===1?hash('bad-genesis'):zero;let s=['EA001-ANCHOR-V1',...a,''].join('\n');trial(s,a,pin(s),false);
a=fields.slice();a[2]=hash('replacement'+t+':'+n);s=['EA001-ANCHOR-V1',...a,''].join('\n');trial(s,a,p,false);trial(s,a,pin(s),true);
prev=p;
}
}}finally{fs.rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,histories:8,scope:'canonical external anchor, exact caller-supplied domain, sequence, checkpoint, witness envelope and predecessor pin; genesis rule; coordinated replacement and repinning accepted; no acquisition, predecessor existence, signatures or independent custody',authority:'HOLD'}));
