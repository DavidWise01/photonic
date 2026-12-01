'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'sa001-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0;
const eq=(a,b)=>{assert.equal(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
try{for(let t=0;t<8;t++){
 const root=path.join(base,String(t));fs.mkdirSync(root);let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,history='',sf=path.join(root,'state');fs.writeFileSync(sf,state);fs.writeFileSync(path.join(root,'custody.lock'),'');
 const inspect=()=>run('sa001_inventory',root);
 const snapshot=()=>JSON.stringify(fs.readdirSync(root).sort().map(n=>[n,fs.readFileSync(path.join(root,n)).toString('hex')]));
 function verify(n,pending){let before=snapshot(),r=inspect(),staged=pending?Buffer.byteLength(pending):0,retained=fs.readdirSync(root).filter(n=>n!=='intent.pending').reduce((s,n)=>s+fs.statSync(path.join(root,n)).size,0),sp=pin('PHOTON16-ST002-STATE',state),pp=pending?pin('PHOTON16-ST002-INTENT',pending):'-',ip=pin('PHOTON16-SA001-INVENTORY',sp+'\n'+n+'\n'+retained+'\n'+staged+'\n'+pp+'\n'+history);eq(r.status,0);eq(r.stdout,'INVENTORY '+retained+' '+staged+' '+n+' '+sp+' '+ip+' LOCAL_COOPERATIVE_ONLY AUTHORITY_HOLD\n');eq(snapshot(),before);}
 verify(0,null);
 for(let seq=1;seq<=4;seq++){let sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+seq),batch=['PHOTON16-ST001-V1',prev,seq,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),pending=path.join(root,'intent.pending'),ev=path.join(root,'observation-'+String(seq).padStart(20,'0')),used=path.join(root,'used-'+nonce);fs.writeFileSync(file,batch);
 eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);let intent=fs.readFileSync(pending,'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent);verify(seq-1,intent);
 eq(run('st003_commit',root,sp,ip,nonce).status,0);state='ST002-STATE-V1\n'+seq+'\n'+bp+'\n';prev=bp;history+=seq+' '+ip+'\n';verify(seq,null);
 let marker=fs.readFileSync(used,'utf8');fs.writeFileSync(used,'corrupt');eq(inspect().status,1);fs.writeFileSync(used,marker);
 fs.writeFileSync(ev,intent.replace('unavailable','invalid'));eq(inspect().status,1);fs.writeFileSync(ev,intent);
 fs.renameSync(ev,ev+'.missing');eq(inspect().status,1);fs.renameSync(ev+'.missing',ev);
 let extra=path.join(root,'unknown');fs.writeFileSync(extra,'x');eq(inspect().status,1);fs.unlinkSync(extra);
 fs.writeFileSync(path.join(root,'state.pending'),state);eq(inspect().status,1);fs.unlinkSync(path.join(root,'state.pending'));
 fs.renameSync(used,used+'.saved');fs.symlinkSync(used+'.saved',used);eq(inspect().status,1);fs.unlinkSync(used);fs.renameSync(used+'.saved',used);
 verify(seq,null);cases++;
 }
}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,histories:8,scope:'full bounded local logical inventory replay from genesis; clean or prepared directory only; cooperative lock, no physical allocation, hostile filesystem, external custody or mandatory enforcement',authority:'HOLD'}));
