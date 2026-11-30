'use strict';
// CE-006 native/WASM/oracle parity over boundary vectors. .dlw
const fs=require('node:fs'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
(async()=>{const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2]));const w=instance.exports,bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n;let checks=0,cases=0,counts=[0,0,0,0];const eq=(a,b)=>{assert.equal(a,b);checks++};
for(const r of [1n,32n,1024n,max])for(const i of [0n,1n,256n,max])for(const s of [0,1])for(const p of [0,1])for(const b of [0n,35454n,1048577n])for(const read of [0n,1024n,max])for(const disk of [0n,1064960n,max]){
const expected=i===0n||i>r?0:s===0&&p===1&&b>0n&&b<=1048576n&&read>=1n?1:read>=r&&i*4096n+16384n<=disk?2:r*(i+1n)<=read?3:0;
const got=w.ce_select(s,p,b,r,i,read,disk);eq(got,expected);
const native=spawnSync(bin,[s?'current':'historical',p?'accepted':'absent',b,r,i,read,disk].map(String),{encoding:'utf8'});eq(native.status,0);eq(native.stdout,'ROUTE '+['Hold','Pinned','Indexed','Streaming'][expected]+' SCOPE '+(s?'Current':'Historical')+' ESTIMATES_ONLY NO_EXECUTION AUTHORITY_HOLD\n');counts[got]++;cases++;}
eq(w.ce_select(2,1,1n,1n,1n,max,max),0);eq(w.ce_select(0,2,1n,1n,1n,max,max),0);
console.log(JSON.stringify({cases,checks,counts,scope:'native process, WASM shared policy, independent bigint reference; estimates only; no resource enforcement or observer execution',authority:'HOLD'}));})().catch(e=>{console.error(e);process.exitCode=1});
