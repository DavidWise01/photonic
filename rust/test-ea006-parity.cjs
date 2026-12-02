'use strict';
// EA-006 independent BigInt oracle and exact positional diagnostics. .dlw
const fs=require('node:fs'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
(async()=>{const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2])),bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n;
let checks=0,cases=0,conflicts=0,unanimous=0;const lines=[],expected=[];
const eq=(a,b)=>{assert.equal(a,b);checks++},pack=a=>a.reduce((x,y)=>(x<<64n)|y,0n);
const A=[0n,1n<<63n,max,19n],B=[3n,max,0n,1n<<63n];
function trial(s,h,cp,env,w){
const args=[s,h,...cp,...env,...w.flat()];let answer;
if(w.some(x=>x[0]>2n))answer=4294967295;
else{let u=0,i=0,a=0,m=0;const claims=[];
for(let p=0;p<4;p++){const x=w[p],bit=2**p;
if(x[0]===0n)u+=bit;else if(x[0]===1n)i+=bit;else{a+=bit;const claim=[x[1],pack(x.slice(2,6)),pack(x.slice(6,10))].join(':');claims.push(claim);if(claim===[s,pack(cp),pack(env)].join(':'))m+=bit;}}
const conflict=new Set(claims).size>1,uni=m===15&&s===h,cls=conflict?1:s!==h?2:u||i?3:uni?4:5;
answer=u+16*i+256*a+4096*m+65536*Number(conflict)+131072*Number(uni)+262144*cls;if(conflict)conflicts++;if(uni)unanimous++;}
eq(instance.exports.ea_reconcile(...args)>>>0,answer);lines.push(args.join(' '));expected.push(answer);cases++;}
for(const s of [0n,1n,1n<<53n,1n<<63n,max]){
const other=s^1n,variants=[[0n,s,...A,...B],[1n,s,...A,...B],[2n,s,...A,...B],[2n,s,...B,...B],[2n,other,...A,...B],[2n,s,...A,...A]];
for(const a of variants)for(const b of variants)for(const c of variants)for(const d of variants)for(const h of [s,other])trial(s,h,A,B,[a,b,c,d]);}
const good=[2n,max,...A,...B];
for(let pos=0;pos<4;pos++)for(let bit=0;bit<512;bit++){let changed=good.slice();changed[2+Math.floor(bit/64)]^=1n<<BigInt(bit%64);let w=[good,good,good,good];w[pos]=changed;trial(max,max,A,B,w);}
for(let pos=0;pos<4;pos++){let w=[good,good,good,good];w[pos]=[3n,...good.slice(1)];trial(max,max,A,B,w);}
const r=spawnSync(bin,[],{input:lines.join('\n')+'\n',encoding:'utf8',maxBuffer:32*1024*1024});eq(r.status,0);const output=r.stdout.trim().split('\n');eq(output.length,expected.length);for(let i=0;i<expected.length;i++)eq(output[i],String(expected[i]));
console.log(JSON.stringify({checks,cases,conflicts,unanimous,scope:'shared native/WASM advisory reconciliation against separate BigInt reference; exact 64-bit sequence and two 256-bit commitments per evidence position; no signature verification, acquisition or recovery authority',authority:'HOLD'}));})().catch(e=>{console.error(e);process.exitCode=1});
