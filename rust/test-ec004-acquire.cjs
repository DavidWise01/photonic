'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const base=fs.mkdtempSync(path.join(os.tmpdir(),'ec004-')),bin=path.resolve(process.argv[2]);let checks=0;const eq=(a,b)=>{assert.equal(a,b);checks++},hash=b=>crypto.createHash('sha256').update(b).digest('hex'),pin=b=>hash(Buffer.concat([Buffer.from('PHOTON16-EC001-RECEIPT\0'),b]));
try{for(let t=0;t<8;t++)for(let e=1;e<=4;e++){let source='source-'+t,f=path.join(base,'receipt'),b=Buffer.from(['PHOTON16-EC001-V1','archive-'+t,e*4,hash('anchor'+t+'-'+e),hash('roster'+t),hash('nonce'+t+'-'+e),1700000000+e,''].join('\n')),p=pin(b);
const run=(file=f,expected=p,s=source)=>spawnSync(bin,[s,file,expected],{encoding:'utf8'});
let missing=run();eq(missing.status,0);eq(missing.stdout,'SOURCE '+source+' UNAVAILABLE NOT_FOUND CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');
fs.writeFileSync(f,b);let good=run();eq(good.status,0);eq(good.stdout,'SOURCE '+source+' ACQUIRED_MATCH BYTES '+b.length+' RAW_SHA256 '+hash(b)+' RECEIPT_PIN '+p+' CUSTODY_UNVERIFIED AUTHORITY_HOLD\n');eq(fs.readFileSync(f).equals(b),true);
eq(run(f,'0'.repeat(64)).stdout.includes('ACQUIRED_INVALID'),true);eq(run(base).stdout.includes('UNSUPPORTED_FILE_TYPE'),true);
let link=f+'-link';fs.symlinkSync(f,link);eq(run(link).stdout.includes('UNSUPPORTED_FILE_TYPE'),true);fs.unlinkSync(link);
fs.writeFileSync(f,Buffer.alloc(1025));eq(run().stdout.includes('CAP_EXCEEDED'),true);
let replacement=Buffer.from('replacement');fs.writeFileSync(f,replacement);eq(run().stdout.includes('ACQUIRED_INVALID'),true);eq(run(f,pin(replacement)).stdout.includes('ACQUIRED_MATCH'),true);
eq(run(f,p,'bad/source').status,1);eq(run(f,'bad').status,1);eq(fs.readFileSync(f).equals(replacement),true);fs.unlinkSync(f);}
console.log(JSON.stringify({checks,histories:8,fixtures:32,scope:'local file acquisition, bounded bytes, raw and domain-separated digests; caller source label and pin; no authenticated transport, semantics, independent custody or remote acquisition',authority:'HOLD'}));}finally{fs.rmSync(base,{recursive:true,force:true})}
