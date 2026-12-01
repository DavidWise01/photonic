'use strict';
// MH-004 create-only allowlisted Linux distribution. .dlw
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const allow=['st002_prepare','sa001_inventory','sa002_reservation','sc001_checkpoint','sc002_history','sc003_successor','mh002_commit','mh003_inspect'];
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function build(source,dest){
const files=allow.map(name=>{const p=path.join(source,name),m=fs.lstatSync(p);if(!m.isFile()||!(m.mode&0o111))throw Error('not executable '+name);const b=fs.readFileSync(p);return {name,b};});
fs.mkdirSync(dest);
for(const {name,b} of files)fs.writeFileSync(path.join(dest,name),b,{flag:'wx',mode:0o755});
const manifest={schema:'photon16.mh004.distribution/1',authority:'HOLD',scope:'packaging only',files:files.map(({name,b})=>({name,bytes:b.length,sha256:hash(b)}))};
fs.writeFileSync(path.join(dest,'manifest.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});
return manifest;
}
function verify(dest,expected){
const raw=fs.readFileSync(path.join(dest,'manifest.json'));if(hash(raw)!==expected)throw Error('fixed manifest mismatch');
const m=JSON.parse(raw);if(m.schema!=='photon16.mh004.distribution/1'||m.authority!=='HOLD'||JSON.stringify(m.files.map(f=>f.name))!==JSON.stringify(allow))throw Error('manifest schema');
if(JSON.stringify(fs.readdirSync(dest).sort())!==JSON.stringify([...allow,'manifest.json'].sort()))throw Error('unexpected distribution member');
for(const f of m.files){const p=path.join(dest,f.name),st=fs.lstatSync(p);if(!st.isFile()||!(st.mode&0o111)||st.size!==f.bytes||hash(fs.readFileSync(p))!==f.sha256)throw Error('member mismatch '+f.name);}
return m;
}
module.exports={build,verify,allow,hash};
if(require.main===module){try{const [mode,a,b]=process.argv.slice(2);if(mode==='build'){build(a,b);console.log('PACKAGE_CREATED '+hash(fs.readFileSync(path.join(b,'manifest.json')))+' AUTHORITY_HOLD');}else if(mode==='verify'){verify(a,b);console.log('PACKAGE_MATCH AUTHORITY_HOLD');}else throw Error('mode');}catch(e){console.error(e.message);process.exitCode=1;}}
