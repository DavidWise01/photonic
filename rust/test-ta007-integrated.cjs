'use strict';
// TA-007 test-only temporal dispatch; never grants execution authority. .dlw
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ta007-')),bins=path.resolve(process.argv[2]);let checks=0,calls=0;const eq=(a,b)=>{assert.equal(a,b);checks++},hash=b=>crypto.createHash('sha256').update(b).digest('hex');
try{for(let t=0;t<8;t++){let root=path.join(base,'a'+t),d=path.join(root,'requests'),idx=path.join(base,'i'+t),cp=path.join(base,'c'+t);fs.mkdirSync(d,{recursive:true});const run=(b,...args)=>spawnSync(path.join(bins,b),args.map(String),{encoding:'utf8'});let expected;function cycle(e){let r=run('si003_epoch',root,'A','r'+e,0,256,e);eq(r.status,0);if(e===1)expected=r.stdout.split('\n')[0].replace('ISSUED','FOUND');for(const k of ['C','O','R'])eq(run('si003_epoch',root,k,'r'+e).status,0);}
for(let e=1;e<=4;e++)cycle(e);
const snapshot=()=>hash(fs.readdirSync(d).sort().map(x=>fs.readFileSync(path.join(d,x),'hex')).join('|'));
function policy(scope,pin,clean,suffix,q,budget){let r=run('ta005_policy',scope,pin?'yes':'no',clean?'yes':'no',suffix,q,30,2352,3,2,budget);eq(r.status,0);eq(r.stdout.endsWith('ESTIMATES_ONLY NO_EXECUTION AUTHORITY_HOLD\n'),true);return r.stdout.split(' ')[1];}
let serial=0;
function dispatch(scope,pin,clean,suffix,q,budget,commitment,checkpointPin){let route=policy(scope,pin,clean,suffix,q,budget),r=null;
if(route==='Hold')return {route,r};
calls++;
if(route==='Fresh')r=run('am004_index',root,'r1',path.join(base,'scratch'+t+'-'+(++serial)));
else if(route==='Prepare'){r=run('ce003_compact',root,'r1',idx);if(r.status===0)r=run('ce004_pinned',root,idx,hash(fs.readFileSync(idx)),'r1');}
else if(route==='Reuse')r=run('ce004_pinned',root,idx,commitment,'r1');
else if(route==='Renew')r=run('ta004_suffix',root,'extend',cp,checkpointPin,path.join(base,'next'+t+'-'+(++serial)));
else throw Error('unknown route');return {route,r};}
function good(x,route){eq(x.route,route);eq(x.r.status,0);eq(x.r.stdout.split('\n')[0].replace('HISTORICAL_FOUND','FOUND'),expected);}
let before=snapshot();good(dispatch('current',true,true,0,256,100000),'Fresh');good(dispatch('historical',false,true,0,256,100000),'Prepare');let original=fs.readFileSync(idx),pin=hash(original);good(dispatch('historical',true,true,0,256,100000,pin),'Reuse');
let count=calls,x=dispatch('current',true,true,0,256,1,pin);eq(x.route,'Hold');eq(x.r,null);eq(calls,count);eq(snapshot(),before);
x=dispatch('historical',true,true,0,256,100000,'0'.repeat(64));eq(x.route,'Reuse');eq(x.r.status,1);eq(x.r.stdout,'');
eq(run('ta004_suffix',root,'seal',cp).status,0);let old=fs.readFileSync(cp),cpPin=hash(old);cycle(5);before=snapshot();
x=dispatch('suffix',true,true,4,256,100000,pin,cpPin);eq(x.route,'Renew');eq(x.r.status,0);eq(x.r.stdout.includes('READS 4 PREFIX_BYTES_UNVERIFIED AUTHORITY_HOLD'),true);let next=path.join(base,'next'+t+'-'+serial),full=path.join(base,'full'+t);eq(run('ta004_suffix',root,'seal',full).status,0);eq(fs.readFileSync(next).equals(fs.readFileSync(full)),true);
x=dispatch('suffix',true,true,4,256,100000,pin,'0'.repeat(64));eq(x.route,'Renew');eq(x.r.status,1);eq(x.r.stdout,'');
let tail=path.join(d,'req-00000000000000000020'),saved=fs.readFileSync(tail);fs.writeFileSync(tail,'torn');x=dispatch('suffix',true,true,4,256,100000,pin,cpPin);eq(x.r.status,1);eq(x.r.stdout,'');x=dispatch('current',true,true,4,256,100000,pin,cpPin);eq(x.route,'Fresh');eq(x.r.status,1);eq(x.r.stdout,'');good(dispatch('historical',true,true,0,256,100000,pin),'Reuse');fs.writeFileSync(tail,saved);
eq(snapshot(),before);eq(fs.readFileSync(cp).equals(old),true);eq(fs.readFileSync(idx).equals(original),true);
}
console.log(JSON.stringify({checks,histories:8,dispatches:calls,scope:'test-only dispatch, one representative historical lookup per selected plan; renewal returns checkpoint only, not subsequent queries; conditional prefix unverified; no resource enforcement or production authority',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
