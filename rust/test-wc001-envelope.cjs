'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'wc001-')),file=path.join(dir,'envelope'),bin=path.resolve(process.argv[2]);let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=s=>hash('PHOTON16-WC001-ENVELOPE\0'+s);
try{for(let t=0;t<8;t++){
 const cp=hash('cp'+t),prev=hash('prev'+t),q=hash('q'+t),n=String(t+1),base=['WC001-WITNESSES-V1',cp,prev,q,n,...[1,2,3].map(i=>'W'+i+' domain-'+i+' '+hash('key'+i+t)+' '+hash('claim'+i+t)),''];
 function trial(lines,ok,args=[cp,prev,q,n],fixed){const s=lines.join('\n');fs.writeFileSync(file,s);const r=spawnSync(bin,[file,...args,fixed||pin(s)],{encoding:'utf8'});eq(r.status,ok?0:1);eq(fs.readFileSync(file,'utf8'),s);if(ok){eq(r.stdout,'WITNESS_ENVELOPE_MATCH '+n+' '+pin(s)+' DECLARATIONS 3 SIGNATURES_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');accepted++;}cases++;}
 trial(base,true);
 for(let i=0;i<8;i++){const a=base.slice();a[i]+=' ';trial(a,false);}
 for(let i=0;i<4;i++){const args=[cp,prev,q,n];args[i]=i===3?'999':hash('wrong'+i);trial(base,false,args);}
 for(let i=5;i<8;i++){const a=base.slice(),w=a[i].split(' ');w[0]='W9';a[i]=w.join(' ');trial(a,false);}
 for(const field of [1,2]){const a=base.slice(),w=a[6].split(' ');w[field]=a[5].split(' ')[field];a[6]=w.join(' ');trial(a,false);}
 for(const bad of ['0','01','18446744073709551616']){const a=base.slice();a[4]=bad;trial(a,false,[cp,prev,q,bad]);}
 const a=base.slice();a[5]=a[5].replace('domain-1','DOMAIN');trial(a,false);
 const b=base.slice();b[6]=b[6].split(' ').map((v,i)=>i===3?'0'.repeat(64):v).join(' ');trial(b,false);
 trial(base,false,[cp,prev,q,n],hash('wrong'));
 const c=base.slice();[c[5],c[6]]=[c[6],c[5]];trial(c,false);
 trial(base.slice(0,-1),false);
 // A different declaration with a newly supplied matching pin is structurally valid.
 const d=base.slice();d[7]=d[7].split(' ').map((v,i)=>i===3?hash('replacement'+t):v).join(' ');trial(d,false,[cp,prev,q,n],pin(base.join('\n')));trial(d,true);
}}
finally{fs.rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,histories:8,scope:'canonical three declarations with distinct labels and key commitments, fixed envelope pin and shared checkpoint/challenge/sequence; coordinated repinning can pass; no signatures, historical replay or independent custody',authority:'HOLD'}));
