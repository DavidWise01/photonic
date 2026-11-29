'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'tx003-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let trial=0;trial<16;trial++)for(let stage=1;stage<=5;stage++){
 const root=path.join(base,trial+'-'+stage),d=path.join(root,'transactions');fs.mkdirSync(d,{recursive:true});
 const run=(...a)=>spawnSync(bin,[root,...a.map(String)],{encoding:'utf8'}),file=path.join(d,'tx-00000000000000000001');
 const r=run('admit',0,13312,stage);eq(r.status,70+stage);eq(r.stdout,'');
 if(stage===1){eq(fs.existsSync(file),false);eq(run('inspect').stdout.trim(),'STATE 0 0 0 0 '+'0'.repeat(64)+' AUTHORITY_HOLD');const retry=run('admit',0,13312,0);eq(retry.status,0);eq(retry.stdout.startsWith('ISSUED 1 1 0 1\n'),true);}
 else if(stage===2||stage===3){const before=fs.readFileSync(file);eq(before.length,stage===2?0:64);eq(run('inspect').status,1);eq(run('admit',0,13312,0).status,1);eq(fs.readFileSync(file).equals(before),true);}
 else{const line='1 A 1 1 0 1 13312\n',zero='0'.repeat(64),head=crypto.createHash('sha256').update('PHOTON16-TX001-V1\0').update(zero).update(line).digest('hex');const expected=zero+' '+head+'\n'+line;eq(fs.readFileSync(file,'utf8'),expected);eq(run('inspect').stdout.trim(),'STATE 1 13312 1 0 '+head+' AUTHORITY_HOLD');eq(run('admit',0,13312,0).status,1);eq(fs.readFileSync(file,'utf8'),expected);}
 eq(fs.readdirSync(d).length,1);
}console.log(JSON.stringify({histories:80,interruptionBoundaries:5,checks,scope:'controlled process exit; partial records retained; complete unsynced write visible but power-loss durability unverified; same-worker retry denied',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
