import assert from 'node:assert/strict';
import fs from 'node:fs';
import {Lifecycle} from '../photon16/qualification/ri004-lifecycle.mjs';
const e=(await WebAssembly.instantiate(fs.readFileSync(process.argv[2]),{})).instance.exports;
let checks=0;
for(let seed=0;seed<256;seed++){
 e.photon_rg_reset();const a=new Lifecycle(e),workers=[],keys=[];let calls=0;
 for(let i=0;i<3;i++){assert.equal(e.photon_rg_step(0,i),1);assert.equal(e.photon_rg_step(1,0),1);const w={terminate(){calls++;if(i===seed%3)throw Error('simulated termination failure');}};workers.push(w);keys.push(a.bind(i,w));}
 for(let j=0;j<3;j++){const i=(seed+j)%3,w=workers[i],key=keys[i];assert.equal(a.cancel(i,workers[(i+1)%3]),false);assert.equal(a.cancel(i,w),true);assert.equal(a.cancel(i,w),false);assert.equal(a.observe(i,w,{key}),false);assert.equal(a.observe(i,w,{key:a.snapshot().slots[i].key}),false);const s=a.snapshot();assert.equal(s.reservedBytes,17408);assert.equal(s.active,3);assert.equal(s.conserved,true);assert.equal(s.slots[i].state,i===seed%3?'TERMINATION_ERROR':'TERMINATION_INVOKED');checks+=9;}
 assert.equal(calls,3);assert.equal(e.photon_rg_step(0,1),1);assert.equal(e.photon_rg_step(1,0),0);checks+=3;
}
console.log(JSON.stringify({schedules:256,checks,scope:'compiled WASM, mock termination and delayed messages',authority:'HOLD'}));
