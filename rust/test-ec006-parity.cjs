'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict'),path=require('node:path'),{spawnSync}=require('node:child_process');
(async()=>{let {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2])),w=instance.exports,bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n,checks=0,cases=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
let v=[[0,0n,0n,0n,0n],[1,0n,0n,0n,0n],[2,0n,0n,0n,0n],[2,1n,0n,0n,0n],[2,0n,1n,0n,0n],[2,0n,0n,1n,0n],[2,0n,0n,0n,1n],[2,max,max,max,max],[2,1n<<63n,0n,0n,0n]];
const token=x=>x[0]===0?'unavailable':x[0]===1?'invalid':x.slice(1).map(n=>n.toString(16).padStart(16,'0')).join('');
for(const x of v)for(const y of v)for(const z of v){let a=[x,y,z],t=a.map(token),u=0,i=0,m=0;for(let n=0;n<3;n++){if(a[n][0]===0)u|=1<<n;else if(a[n][0]===1)i|=1<<n;else m|=1<<n}let c=Number(new Set(t.filter((_,n)=>a[n][0]===2)).size>1),all=Number(m===7&&!c),expected=u|(i<<3)|(m<<6)|(c<<9)|(all<<10);eq(w.ec_report(...a.flat())>>>0,expected);let native=spawnSync(bin,t,{encoding:'utf8'});eq(native.status,0);eq(native.stdout,'UNAVAILABLE '+u+' INVALID '+i+' MATCHED '+m+' CONFLICT '+c+' UNANIMOUS '+all+' W1 '+t[0]+' W2 '+t[1]+' W3 '+t[2]+' CALLER_EVIDENCE_UNVERIFIED AUTHORITY_HOLD\n');cases++}
for(let j=0;j<3;j++){let a=[...v[2],...v[2],...v[2]];a[j*5]=3;eq(w.ec_report(...a)>>>0,0x80000000)}
console.log(JSON.stringify({cases,checks,scope:'full 256-bit commitment comparison, shared Rust reconciliation versus JavaScript reference; caller evidence unverified',authority:'HOLD'}));})().catch(e=>{console.error(e);process.exitCode=1});
