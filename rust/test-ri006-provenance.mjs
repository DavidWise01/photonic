import assert from 'node:assert/strict';
import {EvidenceLedger} from '../photon16/qualification/ri006-provenance.mjs';
let checks=0;
for(let seed=0;seed<256;seed++){
 const l=new EvidenceLedger(),row=(id,channel,root,run='r',status='OBSERVED',bytes=0)=>({id,channel,root,run,status,bytes,metric:'test'});
 assert.ok(l.append(row('a','logical','same')));assert.ok(l.append(row('b','browser','same')));assert.ok(l.append(row('c','external','other')));
 assert.equal(l.adjudicate('r').distinctRootAssignment,false);assert.equal(l.adjudicate('r').authority,'HOLD');
 assert.ok(l.append(row('d','browser','third','different')));assert.equal(l.adjudicate('r').distinctRootAssignment,false);
 assert.ok(l.append(row('e','browser','third','r','UNAVAILABLE',null)));assert.equal(l.adjudicate('r').distinctRootAssignment,false);
 assert.ok(l.append(row('f','browser','third')));assert.equal(l.adjudicate('r').distinctRootAssignment,true);assert.equal(l.adjudicate('r').independence,'UNVERIFIED');
 assert.equal(l.append(row('f','external','fourth')),false);assert.equal(l.append(row('g','external','fourth','r','OBSERVED',-1)),false);assert.equal(l.append(row('h','external','fourth','r','UNAVAILABLE',0)),false);
 const s=l.snapshot();s[0].root='changed';assert.equal(l.snapshot()[0].root,'same');checks+=15;
 for(let i=6;i<256;i++)assert.ok(l.append(row('extra'+i,'logical','same')));assert.equal(l.append(row('overflow','logical','same')),false);assert.equal(l.snapshot().length,256);checks+=252;
}
console.log(JSON.stringify({schedules:256,checks,scope:'declared provenance only',authority:'HOLD'}));
