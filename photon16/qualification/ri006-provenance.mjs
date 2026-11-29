// RI-006: observation provenance; declared ancestry is not authenticated. .dlw
const channels=Object.freeze({logical:'logical reservation',browser:'browser runtime',external:'external process'});
export class EvidenceLedger{
 #rows=[]; #ids=new Set();
 append(r){
 if(this.#rows.length>=256||!r||!Object.hasOwn(channels,r.channel)||typeof r.id!=='string'||!r.id||r.id.length>128||this.#ids.has(r.id)||typeof r.root!=='string'||!r.root||r.root.length>128||typeof r.run!=='string'||!r.run||r.run.length>128||!['OBSERVED','UNAVAILABLE'].includes(r.status))return false;
 if(r.status==='OBSERVED'?(!Number.isSafeInteger(r.bytes)||r.bytes<0):r.bytes!==null)return false;
 if(typeof r.metric!=='string'||!r.metric||r.metric.length>128)return false;
 this.#ids.add(r.id);this.#rows.push(Object.freeze({id:r.id,channel:r.channel,root:r.root,run:r.run,status:r.status,bytes:r.bytes,metric:r.metric}));return true;
 }
 snapshot(){return this.#rows.map(r=>({...r}));}
 adjudicate(run){
 const observed=this.#rows.filter(r=>r.run===run&&r.status==='OBSERVED');
 const roots=new Set(observed.map(r=>r.root)),present=new Set(observed.map(r=>r.channel));
 const candidates=Object.keys(channels).map(c=>observed.filter(r=>r.channel===c));
 const distinct=candidates[0].some(a=>candidates[1].some(b=>a.root!==b.root&&candidates[2].some(c=>c.root!==a.root&&c.root!==b.root)));
 return {channels:present.size,declaredRoots:roots.size,distinctRootAssignment:distinct,independence:'UNVERIFIED',authority:'HOLD'};
 }
}
