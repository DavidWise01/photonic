'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'wc004-')),bins=path.resolve(process.argv[2]);let checks=0,cases=0,commits=0;
const eq=(a,b)=>{assert.deepEqual(a,b);checks++},hash=s=>crypto.createHash('sha256').update(s).digest('hex'),pin=(d,s)=>hash(d+'\0'+s),run=(b,...a)=>spawnSync(path.join(bins,b),a.map(String),{encoding:'utf8'}),zero='0'.repeat(64);
const snap=d=>Object.fromEntries(fs.readdirSync(d).sort().map(n=>[n,hash(fs.readFileSync(path.join(d,n)))]));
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
for(let i=0;i<3;i++){const h=path.join(dirs[i],'highwater'),old=fs.readFileSync(h);fs.writeFileSync(h,record(i,n,ap,ep));deny();fs.writeFileSync(h,old);const s=fs.readFileSync(sf[i]);fs.writeFileSync(sf[i],Buffer.alloc(64));deny();fs.writeFileSync(sf[i],s);}
const r=call();eq(r.status,0);eq(r.stdout.includes('WITNESS '+wp),true);commits++;
const suffix=String(n).padStart(20,'0'),newcp=path.join(custody,'checkpoint-'+suffix);eq(fs.readFileSync(newcp,'utf8'),ce);eq(fs.readFileSync(high,'utf8'),'SC005-HIGHWATER-V1\n'+n+'\n'+np+'\n');eq(fs.readFileSync(path.join(root,'state'),'utf8'),next);
for(let i=0;i<3;i++){eq(fs.readFileSync(path.join(dirs[i],'highwater'),'utf8'),record(i,n,np,wp));eq(fs.readFileSync(path.join(dirs[i],'accepted-'+suffix),'utf8'),record(i,n,np,wp));}
eq(fs.existsSync(path.join(custody,'witness.pending')),false);eq(fs.readFileSync(path.join(custody,'witness-'+suffix),'utf8'),['WC004-BINDING-V1',n,np,ip,rp,wp,''].join('\n'));eq(fs.existsSync(path.join(custody,'witness-proof-'+suffix)),true);deny();cases++;cp=newcp;ap=np;ep=wp;state=next;prev=bp;
}
}}finally{fs.rmSync(base,{recursive:true,force:true})}
console.log(JSON.stringify({checks,cases,commits,histories:8,scope:'mandatory signed predicted checkpoint, intent challenge and reservation/prior-envelope claim binding under five ordered local locks; witness proof retained; partial publication recovery, legacy bypass and independent custody unqualified',authority:'HOLD'}));
