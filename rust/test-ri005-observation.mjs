import assert from 'node:assert/strict';
import fs from 'node:fs';
import {observeResources,observeAggregate} from '../photon16/qualification/ri005-observation.mjs';
const e=(await WebAssembly.instantiate(fs.readFileSync(process.argv[2]),{})).instance.exports;
let checks=0;
for(let seed=0;seed<256;seed++){
 e.photon_rg_reset();for(let i=0;i<3;i++){assert.equal(e.photon_rg_step(0,i),1);assert.equal(e.photon_rg_step(1,0),1);}
 const before=Array.from({length:10},(_,i)=>e.photon_rg_metric(i));
 const observations=[{}, {memory:{usedJSHeapSize:0}}, {memory:{usedJSHeapSize:123456}}, {memory:{usedJSHeapSize:-1}}, {memory:{usedJSHeapSize:NaN}}, {get memory(){throw Error('denied')}}];
 for(let i=0;i<observations.length;i++){const o=observeResources(e,observations[i]);assert.equal(o.declared.bytes,17408);assert.equal(o.linear.bytes,e.memory.buffer.byteLength);assert.equal(o.heap.status,i===1||i===2?'OBSERVED':'UNAVAILABLE');assert.equal(o.heap.bytes,i===1?0:i===2?123456:null);assert.equal(o.physicalWorker.bytes,null);assert.equal(o.authority,'HOLD');assert.deepEqual(Array.from({length:10},(_,j)=>e.photon_rg_metric(j)),before);checks+=7;}
 for(const p of [{},{measureUserAgentSpecificMemory:async()=>({bytes:2048})},{measureUserAgentSpecificMemory:async()=>{throw Error('denied')}},{measureUserAgentSpecificMemory:async()=>({bytes:-1})}]){const o=await observeAggregate(p);assert.equal(o.bytes,p.measureUserAgentSpecificMemory&&o.status==='OBSERVED'?2048:null);assert.deepEqual(Array.from({length:10},(_,j)=>e.photon_rg_metric(j)),before);checks+=2;}
 for(let i=0;i<3;i++)assert.equal(e.photon_rg_step(3,i),1);
 const after=observeResources(e,{});assert.equal(after.declared.bytes,17408);assert.equal(after.physicalWorker.status,'UNAVAILABLE');checks+=2;
}
console.log(JSON.stringify({schedules:256,checks,linearBytes:e.memory.buffer.byteLength,scope:'compiled WASM capacity; mocked browser metrics; no worker RSS',authority:'HOLD'}));
