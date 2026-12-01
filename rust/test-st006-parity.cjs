'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict'),path=require('node:path'),{spawnSync}=require('node:child_process');
(async()=>{
 const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2])),bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n,cap=1048576n;
 let checks=0,cases=0,accepted=0,denied=0;
 const eq=(a,b)=>{assert.equal(a,b);checks++};
 function trial(r,s,n,i){
  const total=r+s+i+201n,ok=i>0n&&i<=1280n&&s>=i&&n<1024n&&total<=cap,expected=ok?total:0n;
  eq(BigInt.asUintN(64,instance.exports.st_retention(r,s,n,i)),expected);
  const native=spawnSync(bin,[r,s,n,i].map(String),{encoding:'utf8'});
  eq(native.status,0);eq(native.stdout,(ok?'ADMIT_CANDIDATE':'HOLD')+' '+expected+' CALLER_INVENTORY_UNVERIFIED AUTHORITY_HOLD\n');
  cases++;if(ok)accepted++;else denied++;
 }
 for(const r of [0n,1n,100n,1047000n,1048575n,1048576n,max])
 for(const s of [0n,1n,1280n,2560n,max])
 for(const n of [0n,1n,1023n,1024n,max])
 for(const i of [0n,1n,1280n,1281n,max])trial(r,s,n,i);
 for(const i of [1n,64n,256n,512n,1024n,1280n])for(const s of [i,i+1n,i+1280n])for(const n of [0n,1023n,1024n])for(const delta of [-1n,0n,1n]){
  trial(cap-s-i-201n+delta,s,n,i);
 }
 for(const x of [1n<<63n,max-1n,max]){trial(x,1280n,0n,1280n);trial(0n,x,0n,1280n);trial(0n,1280n,x,1280n);trial(0n,1280n,0n,x);}
 console.log(JSON.stringify({cases,checks,accepted,denied,scope:'native and WASM shared logical retention policy against separate BigInt arithmetic; caller inventory unverified; no actual allocator or transaction enforcement',authority:'HOLD'}));
})().catch(e=>{console.error(e);process.exitCode=1});
