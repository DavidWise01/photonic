// RI-004 isolated lifecycle; never authorizes simulated return. .dlw
export class Lifecycle {
 #e; #slots=new Map();
 constructor(e){if(e.photon_rg_abi()!==1||typeof e.photon_rg_identity!=='function')throw Error('ABI');this.#e=e;}
 #key(i){return Array.from({length:4},(_,j)=>this.#e.photon_rg_identity(i,j)>>>0);}
 bind(i,w){if(!Number.isInteger(i)||i<0||i>2||!w||typeof w.terminate!=='function'||this.#slots.has(i)||[...this.#slots.values()].some(b=>b.w===w))throw Error('binding');const k=this.#key(i);if(k[0]===4294967295||k[1]!==i||k[3]!==0)throw Error('identity');this.#slots.set(i,{w,k,state:'RUNNING',accepted:false});return [...k];}
 observe(i,w,data){const b=this.#slots.get(i);if(!b||b.w!==w||b.state!=='RUNNING'||b.accepted||!Array.isArray(data?.key)||data.key.length!==4||!b.k.every((v,j)=>v===data.key[j]&&v===this.#key(i)[j]))return false;b.accepted=true;return true;}
 cancel(i,w){const b=this.#slots.get(i);if(!b||b.w!==w||b.state!=='RUNNING')return false; b.state='FENCED';const k=this.#key(i);if(!b.k.every((v,j)=>v===k[j]))return false;if(this.#e.photon_rg_step(3,i)!==1)return false;b.k=this.#key(i);try{w.terminate();b.state='TERMINATION_INVOKED';}catch{b.state='TERMINATION_ERROR';}return true;}
 snapshot(){return {slots:[...this.#slots].map(([slot,b])=>({slot,state:b.state,key:[...b.k]})),reservedBytes:this.#e.photon_rg_metric(1),active:this.#e.photon_rg_metric(0),conserved:this.#e.photon_rg_metric(8)===1,authority:'HOLD'};}
}
