'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'si002-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++};
try{for(let t=0;t<16;t++)for(let stage=1;stage<=5;stage++){
 const root=path.join(base,t+'-'+stage),d=path.join(root,'requests');fs.mkdirSync(d,{recursive:true});
 const run=(...a)=>spawnSync(bin,[root,...a.map(String)],{encoding:'utf8'}),file=path.join(d,'req-00000000000000000001');
 const zero='0'.repeat(64),body='alpha\n1 A 1 1 0 1 13312\n',digest=crypto.createHash('sha256').update('PHOTON16-SI001-V1\0'+zero+body).digest('hex'),envelope=zero+' '+digest+'\n'+body;
 const issued='ISSUED alpha 1 1 0 1 1 '+digest+'\nSTATE 1 13312 '+digest+' AUTHORITY_HOLD';
 const r=run('alpha',0,13312,stage);eq(r.status,70+stage);eq(r.stdout,'');
 if(stage===1){eq(fs.existsSync(file),false);eq(run().stdout.trim(),'STATE 0 0 '+zero+' AUTHORITY_HOLD');eq(run('alpha',0,13312,0).stdout.trim(),issued);eq(fs.readFileSync(file,'utf8'),envelope);}
 else if(stage===2||stage===3){const before=fs.readFileSync(file);eq(before.length,stage===2?0:64);eq(run().status,1);eq(run('alpha',0,13312,0).status,1);eq(run('beta',1,256,0).status,1);eq(fs.readFileSync(file).equals(before),true);}
 else{eq(fs.readFileSync(file,'utf8'),envelope);eq(run('alpha',0,13312,0).stdout.trim(),issued.replace('ISSUED','REPLAY'));eq(run('alpha',0,256,0).status,1);eq(fs.readFileSync(file,'utf8'),envelope);}
 eq(fs.readdirSync(d).length,1);
 if(stage===1||stage>=4){eq(run('alpha',0,13312,0).stdout.trim(),issued.replace('ISSUED','REPLAY'));eq(fs.readdirSync(d).length,1);}
}console.log(JSON.stringify({histories:80,interruptionBoundaries:5,checks,scope:'controlled process exits; original receipt replay after complete visible record; empty/partial file blocks all admission; unsynced visibility not power-loss proof',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
