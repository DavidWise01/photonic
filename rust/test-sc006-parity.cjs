'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
(async()=>{
const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2])),bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n;
let checks=0,cases=0,accepted=0;
const eq=(a,b)=>{assert.equal(a,b);checks++};
function trial(o,n,h,c,a,b,d){
const pack=x=>x.reduce((s,v)=>(s<<64n)|v,0n);
let expected=Number(n<=o)+2*Number(n>c)+4*Number(o!==h)+8*Number(pack(a)!==pack(b))+16*Number(pack(a)!==pack(d));
let args=[o,n,h,c,...a,...b,...d];
eq(instance.exports.sc_gate(...args),expected);
const r=spawnSync(bin,args.map(String),{encoding:'utf8'});eq(r.status,0);eq(r.stdout,String(expected)+'\n');cases++;if(expected===0)accepted++;
}
const A=[0n,1n<<63n,max,123456789n],B=[0n,1n<<63n,max,123456788n];
for(const o of [0n,1n,1024n,1n<<53n,1n<<63n,max])for(const n of [0n,1n,1024n,1n<<53n,1n<<63n,max])for(const h of [o,o^1n])for(const c of [n,n===0n?0n:n-1n])for(const b of [A,B])for(const d of [A,B])trial(o,n,h,c,A,b,d);
for(let bit=0;bit<256;bit++){const x=A.slice();x[Math.floor(bit/64)]^=1n<<BigInt(bit%64);trial(0n,1n,0n,1n,A,x,A);trial(0n,1n,0n,1n,A,A,x);}
console.log(JSON.stringify({checks,cases,accepted,denied:cases-accepted,scope:'native and WASM shared advisory gate against BigInt reference; exact 256-bit equality, unsigned sequence order; caller supplied commitments, no archive replay or custody authority',authority:'HOLD'}));
})().catch(e=>{console.error(e);process.exitCode=1});
