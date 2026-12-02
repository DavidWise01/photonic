'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ea007-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,commits=0,revivals=0,denials=0;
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
const er=path.join(base,'external-'+t);fs.mkdirSync(er);fs.writeFileSync(path.join(er,'custody.lock'),'');const ek=crypto.generateKeyPairSync('ed25519'),ed=ek.publicKey.export({type:'spki',format:'der'}),ekp=hash(ed),domain='external-'+t;let eprev=zero;
fs.writeFileSync(path.join(er,'highwater'),['EA003-HIGHWATER-V1',domain,ekp,0,zero,0,''].join('\n'));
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
const q=hash('external-challenge'+t+':'+n),anchor=['EA001-ANCHOR-V1',domain,n,np,wp,eprev,''].join('\n'),eap=pin('PHOTON16-EA001-ANCHOR',anchor),receipt=['EA002-ACQUISITION-V1',domain,n,eap,hash(anchor),q,ekp,''].join('\n'),erp=pin('PHOTON16-EA002-RECEIPT',receipt),esig=crypto.sign(null,Buffer.from('PHOTON16-EA002-SIGNATURE-V1\n'+erp+'\n'),ek.privateKey);
const [af,rf,kf,sg]=['ea-anchor','ea-receipt','ea-key','ea-sig'].map(x=>path.join(base,x));[anchor,receipt,ed,esig].forEach((v,i)=>fs.writeFileSync([af,rf,kf,sg][i],v));const time=n*1000;
fs.writeFileSync(path.join(er,'issued-'+q),['EA003-CHALLENGE-V1',domain,ekp,n,eprev,q,eap,time,time+360,''].join('\n'),{flag:'wx'});
const externalOld=capture(er);const consume=()=>run('ea003_consume',af,domain,n,np,wp,eprev,eap,rf,q,kf,ekp,sg,erp,er,time);eq(consume().status,0);
const all=[root,custody,...dirs,er],call=()=>run('ea004_commit',...args,...dirs,er,af,domain,eprev,eap,rf,q,kf,ekp,sg),deny=()=>{const before=all.map(snap);eq(call().status,1);eq(all.map(snap),before);cases++;};
const prepared=all.map(capture);
const externalBefore=snap(er);const r=call();eq(r.status,0);eq(snap(er),externalBefore);eq(fs.readFileSync(path.join(custody,'external-'+String(n).padStart(20,'0')),'utf8'),['EA004-BINDING-V1',n,eap,erp,q,ekp,''].join('\n'));eq(r.stdout.includes('WITNESS '+wp),true);commits++;
const suffix=String(n).padStart(20,'0'),newcp=path.join(custody,'checkpoint-'+suffix);eq(fs.readFileSync(newcp,'utf8'),ce);eq(fs.readFileSync(high,'utf8'),'SC005-HIGHWATER-V1\n'+n+'\n'+np+'\n');eq(fs.readFileSync(path.join(root,'state'),'utf8'),next);
for(let i=0;i<3;i++){eq(fs.readFileSync(path.join(dirs[i],'highwater'),'utf8'),record(i,n,np,wp));eq(fs.readFileSync(path.join(dirs[i],'accepted-'+suffix),'utf8'),record(i,n,np,wp));}
eq(fs.existsSync(path.join(custody,'witness.pending')),false);eq(fs.readFileSync(path.join(custody,'witness-'+suffix),'utf8'),['WC004-BINDING-V1',n,np,ip,rp,wp,''].join('\n'));eq(fs.existsSync(path.join(custody,'witness-proof-'+suffix)),true);const completed=all.map(capture),fixed=path.join(base,'fixed-'+t+'-'+n);fs.writeFileSync(fixed,ce,{flag:'wx'});
eq(run('sc002_history',root,fixed,np).status,0);
// Bit 5 restores external acquisition to issued but not consumed; bits 0..4 restore prepared publication.
for(let mask=0;mask<64;mask++){
 for(let i=0;i<6;i++)restore(all[i],mask&(1<<i)?(i===5?externalOld:prepared[i]):completed[i]);
 if(mask===31){eq(call().status,0);eq(all.map(capture),completed);revivals++;cases++;}
 else{deny();denials++;}
}
// Complete restoration plus renewed consumption revives the original exact publication.
for(let i=0;i<6;i++)restore(all[i],i===5?externalOld:prepared[i]);
eq(consume().status,0);eq(call().status,0);eq(all.map(capture),completed);revivals++;cases++;
restore(root,prepared[0]);eq(run('sc002_history',root,fixed,np).status,1);restore(root,completed[0]);eq(fs.readFileSync(fixed,'utf8'),ce);
eprev=eap;cp=newcp;ap=np;ep=wp;state=next;prev=bp;
}
}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,commits,revivals,denials,histories:8,scope:'64 synthetic restoration masks per commitment, external old means issued not consumed, five publication dirs restored with retained consumed external reference expected to revive; full restore requires reconsumption; no independent custody or real crash',authority:'HOLD'}));
