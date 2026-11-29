// RI-007 integrated adversarial qualification. No operational authority. .dlw
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {Lifecycle} from '../photon16/qualification/ri004-lifecycle.mjs';
import {observeResources} from '../photon16/qualification/ri005-observation.mjs';
import {EvidenceLedger} from '../photon16/qualification/ri006-provenance.mjs';
const e=(await WebAssembly.instantiate(fs.readFileSync(process.argv[2]),{})).instance.exports;
let checks=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++};
for(let seed=0;seed<256;seed++){
 e.photon_rg_reset();const life=new Lifecycle(e),ledger=new EvidenceLedger(),workers=[],keys=[];
 for(let i=0;i<3;i++){eq(e.photon_rg_step(0,i),1);eq(e.photon_rg_step(1,0),1);const w={terminate(){if(i===seed%3)throw Error('synthetic failure')}};workers.push(w);keys.push(life.bind(i,w));}
 const row=(id,channel,root,bytes,status='OBSERVED',run='session')=>({id,channel,root,bytes,status,run,metric:'qualification'});
 for(let j=0;j<3;j++){const i=(seed+j)%3,w=workers[i],k=keys[i];
 eq(life.observe(i,workers[(i+1)%3],{key:k}),false);
 eq(life.observe(i,w,{key:[k[0],k[1],k[2]-1,k[3]]}),false);
 eq(life.observe(i,w,{key:k}),true);eq(life.observe(i,w,{key:k}),false);
 eq(life.cancel(i,w),true);eq(life.cancel(i,w),false);eq(life.observe(i,w,{key:k}),false);
 const s=life.snapshot(),o=observeResources(e,{});
 eq(s.reservedBytes,17408);eq(s.active,3);eq(s.conserved,true);eq(o.declared.bytes,17408);eq(o.physicalWorker.bytes,null);
 eq(ledger.append(row('l'+i,'logical','local',o.declared.bytes)),true);
 eq(ledger.append(row('b'+i,'browser','local',o.linear.bytes)),true);
 eq(ledger.append(row('x'+i,'external','fabricated'+i,0)),true);
 eq(ledger.adjudicate('session').distinctRootAssignment,false);eq(ledger.adjudicate('session').authority,'HOLD');
 }
 eq(ledger.append(row('fake','browser','invented',1)),true);
 eq(ledger.adjudicate('session').distinctRootAssignment,true);eq(ledger.adjudicate('session').independence,'UNVERIFIED');eq(ledger.adjudicate('session').authority,'HOLD');
 eq(ledger.append(row('fake','external','different',0)),false);
 eq(ledger.append(row('missing','external','missing',null,'UNAVAILABLE')),true);
 eq(ledger.append(row('invalid','external','missing',0,'UNAVAILABLE')),false);
 eq(e.photon_rg_step(0,1),1);eq(e.photon_rg_step(1,0),0);
 while(ledger.snapshot().length<256)eq(ledger.append(row('fill'+ledger.snapshot().length,'logical','local',17408)),true);
 const frozen=ledger.snapshot();eq(ledger.append(row('overflow','external','new',0)),false);eq(ledger.snapshot(),frozen);
 eq(life.snapshot().reservedBytes,17408);eq(life.snapshot().authority,'HOLD');
}
console.log(JSON.stringify({schedules:256,checks,scope:'compiled WASM + mock workers + declared evidence',authority:'HOLD'}));
