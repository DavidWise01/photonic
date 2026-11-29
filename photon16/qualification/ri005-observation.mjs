// RI-005 observation only; no admission or recovery authority. .dlw
const unavailable=reason=>({status:'UNAVAILABLE',bytes:null,reason});
const measure=(read,scope)=>{try{const bytes=read();return Number.isSafeInteger(bytes)&&bytes>=0?{status:'OBSERVED',bytes,scope}:unavailable('missing or invalid measurement');}catch{return unavailable('measurement denied or failed');}};
export function observeResources(e,p=globalThis.performance){
 const declared=measure(()=>e.photon_rg_metric(1),'logical numerical reservation');
 const linear=measure(()=>e.memory.buffer.byteLength,'WASM linear address-space capacity');
 const heap=measure(()=>p.memory.usedJSHeapSize,'nonstandard browser heap estimate; not worker-specific');
 return {declared,linear,heap,physicalWorker:unavailable('no independent resident-memory measurement'),authority:'HOLD'};
}
export async function observeAggregate(p=globalThis.performance){
 try{if(typeof p?.measureUserAgentSpecificMemory!=='function')return unavailable('API unavailable');
 const r=await p.measureUserAgentSpecificMemory();return measure(()=>r.bytes,'browser-reported aggregate estimate; not isolated worker RSS');}catch{return unavailable('API denied or failed');}
}
