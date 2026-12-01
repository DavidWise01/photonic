'use strict';
// MH-006 independent reference and exhaustive portable masks. .dlw
const fs=require('node:fs'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
(async()=>{
 const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2])),bin=path.resolve(process.argv[3]),max=(1n<<64n)-1n;
 let checks=0,cases=0,accepted=0,recognized=0;const lines=[],expected=[];
 const eq=(a,b)=>{assert.equal(a,b);checks++};
 const pack=x=>x.reduce((s,v)=>(s<<64n)|v,0n);
 function gate(g,a,b){
 let answer=g>31?128:[0,1,2,3,4].reduce((v,i)=>v+((g&(1<<i))?0:1<<i),0)+(pack(a)===pack(b)?0:32);
 eq(instance.exports.mh_gate(g,...a,...b),answer);lines.push(['g',g,...a,...b].join(' '));expected.push(answer);cases++;if(answer===0)accepted++;
 }
 const stages=[
 [0,0,[3]],[0,0,[0,3]],[0,0,[0,1,3]],[0,0,[0,1,2,3]],[0,0,[0,1,2,3,4]],[0,0,[0,1,2,3,4,5]],[0,0,[0,1,2,3,4,5,6]],
 [1,0,[0,1,2,3,4,5]],[1,0,[0,1,2,4,5]],[1,1,[0,1,4,5]],[1,1,[0,1,4,5,7]],[1,1,[1,4,5,7]]];
 function classify(s,h,m){
 let answer=s>1||h>1||m>255?255:stages.findIndex(([a,b,bits])=>s===a&&h===b&&m===bits.reduce((v,i)=>v+2**i,0))+1;
 eq(instance.exports.mh_classify(s,h,m),answer);lines.push(['c',s,h,m].join(' '));expected.push(answer);cases++;if(answer>0&&answer<255)recognized++;
 }
 const A=[0n,1n<<63n,max,123456789n],B=[0n,1n<<63n,max,123456788n];
 for(let g=0;g<32;g++){gate(g,A,A);gate(g,A,B)}
 for(let bit=0;bit<256;bit++){const x=A.slice();x[Math.floor(bit/64)]^=1n<<BigInt(bit%64);gate(31,A,x)}
 gate(32,A,A);gate(4294967295,A,A);
 for(let s=0;s<2;s++)for(let h=0;h<2;h++)for(let m=0;m<256;m++)classify(s,h,m);
 classify(2,0,0);classify(0,2,0);classify(0,0,256);
 const r=spawnSync(bin,[],{input:lines.join('\n')+'\n',encoding:'utf8'});eq(r.status,0);const output=r.stdout.trim().split('\n');eq(output.length,expected.length);for(let i=0;i<expected.length;i++)eq(output[i],String(expected[i]));
 console.log(JSON.stringify({checks,cases,accepted,recognized,scope:'native and WASM shared advisory masks against independent JS BigInt and artifact-set reference; no archive replay, authentication, filesystem operations or recovery authority',authority:'HOLD'}));
})().catch(e=>{console.error(e);process.exitCode=1});
