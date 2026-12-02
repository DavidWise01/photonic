'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'wc007-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,commits=0,revivals=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,hash(fs.readFileSync(path.join(d,n)))]));
const capture=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,fs.readFileSync(path.join(d,n)).toString('hex')]));
const restore=(d,s)=>{for(const n of fs.readdirSync(d))if(n!=='custody.lock')fs.unlinkSync(path.join(d,n));for(const [n,v] of Object.entries(s))if(n!=='custody.lock')fs.writeFileSync(path.join(d,n),Buffer.from(v,'hex'));};
try{for(let t=0;t<8;t++){
const root=path.join(base,'root-'+t),custody=path.join(base,'custody-'+t),dirs=[0,1,2].map(i=>path.join(base,'w-'+t+'-'+i));for(const d of [root,custody,...dirs]){fs.mkdirSync(d);fs.writeFileSync(path.join(d,'custody.lock'),'');}
const keys=dirs.map(()=>crypto.generateKeyPairSync('ed25519')),der=keys.map(k=>k.publicKey.export({type:'spki',format:'der'})),pins=der.map(hash);
let state='ST002-STATE-V1\n0\n'+zero+'\n',prev=zero,ep=zero;fs.writeFileSync(path.join(root,'state'),state);
let cp=path.join(base,'genesis-'+t);eq(run('sc001_checkpoint','issue',root,cp,zero).status,0);let ap=pin('PHOTON16-SC001-CHECKPOINT',fs.readFileSync(cp,'utf8'));
const high=path.join(custody,'highwater'),record=(i,n,p,e)=>['WC003-HIGHWATER-V1','W'+(i+1),'domain-'+(i+1),pins[i],n,p,e,''].join('\n');
fs.writeFileSync(high,'SC005-HIGHWATER-V1\n0\n'+ap+'\n');for(let i=0;i<3;i++)fs.writeFileSync(path.join(dirs[i],'highwater'),record(i,0,ap,ep));
let retained=Buffer.byteLength(state),commitments='';
for(let n=1;n<=4;n++){
const sp=pin('PHOTON16-ST002-STATE',state),nonce=hash(t+':'+n),batch=['PHOTON16-ST001-V1',prev,n,nonce,hash('A'+t),'unavailable',hash('B'+t),''].join('\n'),bp=pin('PHOTON16-ST001-BATCH',batch),file=path.join(base,'candidate'),out=path.join(base,'res-'+t+'-'+n);fs.writeFileSync(file,batch);
eq(run('st002_prepare',root,file,sp,bp,nonce).status,0);const intent=fs.readFileSync(path.join(root,'intent.pending'),'utf8'),ip=pin('PHOTON16-ST002-INTENT',intent),inv=run('sa001_inventory',root);eq(inv.status,0);
eq(run('sa002_reservation','issue',root,out,sp,inv.stdout.trim().split(' ')[5],ip).status,0);const rp=pin('PHOTON16-SA002-RESERVATION',fs.readFileSync(out,'utf8'));
const next='ST002-STATE-V1\n'+n+'\n'+bp+'\n',marker='ST003-USED-V1\n'+n+'\n'+ip+'\n';retained+=Buffer.byteLength(next)-Buffer.byteLength(state)+Buffer.byteLength(intent)+Buffer.byteLength(marker);commitments+=n+' '+ip+'\n';
const ns=pin('PHOTON16-ST002-STATE',next),iv=pin('PHOTON16-SA001-INVENTORY',[ns,n,retained,0,'-',commitments].join('\n')),ce=['SC001-CHECKPOINT-V1',ap,n,ns,iv,retained,''].join('\n'),np=pin('PHOTON16-SC001-CHECKPOINT',ce);
const env=['WC001-WITNESSES-V1',np,ap,ip,n,...pins.map((p,i)=>'W'+(i+1)+' domain-'+(i+1)+' '+p+' '+pin('PHOTON16-WC004-CLAIM','W'+(i+1)+'\n'+rp+'\n'+ip+'\n'+ep+'\n')),''].join('\n'),wp=pin('PHOTON16-WC001-ENVELOPE',env),ef=path.join(base,'env');fs.writeFileSync(ef,env);
const args=[root,out,rp,cp,ap,custody,ef,wp],sf=[];
for(let i=0;i<3;i++){const k=path.join(base,'key'+i),s=path.join(base,'sig'+i);fs.writeFileSync(k,der[i]);fs.writeFileSync(s,crypto.sign(null,Buffer.from('PHOTON16-WC002-SIGNATURE-V1\nW'+(i+1)+'\n'+wp+'\n'),keys[i].privateKey));args.push(k,s,pins[i]);sf.push(s);}
const all=[root,custody,...dirs],call=()=>run('wc004_commit',...args,...dirs),deny=()=>{const before=all.map(snap);eq(call().status,1);eq(all.map(snap),before);cases++;};
const prepared=all.map(capture);
const r=call();eq(r.status,0);eq(r.stdout.includes('WITNESS '+wp),true);commits++;
const suffix=String(n).padStart(20,'0'),newcp=path.join(custody,'checkpoint-'+suffix);eq(fs.readFileSync(newcp,'utf8'),ce);eq(fs.readFileSync(high,'utf8'),'SC005-HIGHWATER-V1\n'+n+'\n'+np+'\n');eq(fs.readFileSync(path.join(root,'state'),'utf8'),next);
for(let i=0;i<3;i++){eq(fs.readFileSync(path.join(dirs[i],'highwater'),'utf8'),record(i,n,np,wp));eq(fs.readFileSync(path.join(dirs[i],'accepted-'+suffix),'utf8'),record(i,n,np,wp));}
eq(fs.existsSync(path.join(custody,'witness.pending')),false);eq(fs.readFileSync(path.join(custody,'witness-'+suffix),'utf8'),['WC004-BINDING-V1',n,np,ip,rp,wp,''].join('\n'));eq(fs.existsSync(path.join(custody,'witness-proof-'+suffix)),true);const completed=all.map(capture),fixed=path.join(base,'fixed-'+t+'-'+n),proof=path.join(base,'proof-'+t+'-'+n);
fs.writeFileSync(fixed,ce,{flag:'wx'});const originalProof=fs.readFileSync(path.join(custody,'witness-proof-'+suffix));fs.writeFileSync(proof,originalProof,{flag:'wx'});
eq(run('sc002_history',root,fixed,np).status,0);deny();
// All proper nonempty restoration subsets; preserve at least one advanced directory.
for(let mask=1;mask<31;mask++){
 for(let i=0;i<5;i++)restore(all[i],mask&(1<<i)?prepared[i]:completed[i]);
 deny();
}
for(let i=0;i<5;i++)restore(all[i],prepared[i]);
eq(call().status,0);revivals++;eq(all.map(capture),completed);cases++;
eq(run('sc002_history',root,fixed,np).status,0);
// On an earlier prepared root the fixed later checkpoint must not match.
restore(root,prepared[0]);eq(run('sc002_history',root,fixed,np).status,1);restore(root,completed[0]);cases++;
// Fixed original envelope pin and public-key pins reject a substituted signing identity.
const oldSig=fs.readFileSync(sf[0]),keyFile=args[8],oldKey=fs.readFileSync(keyFile),replacement=crypto.generateKeyPairSync('ed25519'),rd=replacement.publicKey.export({type:'spki',format:'der'});
for(let i=0;i<5;i++)restore(all[i],prepared[i]);
fs.writeFileSync(keyFile,rd);fs.writeFileSync(sf[0],crypto.sign(null,Buffer.from('PHOTON16-WC002-SIGNATURE-V1\nW1\n'+wp+'\n'),replacement.privateKey));deny();
fs.writeFileSync(keyFile,oldKey);fs.writeFileSync(sf[0],oldSig);
for(let i=0;i<5;i++)restore(all[i],completed[i]);
eq(fs.readFileSync(fixed,'utf8'),ce);eq(fs.readFileSync(proof),originalProof);
cp=newcp;ap=np;ep=wp;state=next;prev=bp;
}
}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,commits,revivals,histories:8,scope:'all 30 proper nonempty restoration subsets of five directories denied; complete coordinated restoration revives exact authenticated commitment; fixed later checkpoint rejects earlier prepared snapshot; replacement signing key denied with fixed pins; synthetic fixtures, no independent custody, competing re-signed branch, real crash or OS exclusivity qualification',authority:'HOLD'}));
