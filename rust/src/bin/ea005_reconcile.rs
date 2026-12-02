//! EA-005 observation-only reconciliation of four signed reference statements. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid reconciliation reference")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
#[derive(PartialEq,Eq,Debug)]
struct Claim{seq:u64,cp:String,env:String}
enum Obs{Unavailable,Invalid,Authenticated(Claim)}
fn acquire(dir:&Path,pos:usize,pin:&str,scratch:&Path)->io::Result<Obs>{
 let files=["claim","key.der","signature"];
 let mut parts=Vec::new();
 for (i,name) in files.iter().enumerate(){match read(&dir.join(name),[512,44,64][i]){Ok(b)=>parts.push(b),Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(Obs::Unavailable),Err(_)=>return Ok(Obs::Invalid)}}
 let (msg,key,sig)=(&parts[0],&parts[1],&parts[2]);
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||hex(&sha::sha256(key))!=pin{return Ok(Obs::Invalid)}
 let s=match std::str::from_utf8(msg){Ok(s)=>s,Err(_)=>return Ok(Obs::Invalid)};
 let p:Vec<_>=s.split('\n').collect();
 if p.len()!=6||p[0]!="EA005-OBSERVATION-V1"||p[1]!=(if pos==4{"E".to_string()}else{format!("W{pos}")})||!digest(p[3])||!digest(p[4])||!p[5].is_empty(){return Ok(Obs::Invalid)}
 let seq=match p[2].parse::<u64>(){Ok(n) if n.to_string()==p[2]=>n,_=>return Ok(Obs::Invalid)};
 let kp=scratch.join("key");let sp=scratch.join("signature");let mp=scratch.join("message");
 for (p,b) in [(&kp,key),(&sp,sig),(&mp,msg)]{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(b)?;}
 let status=Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(&kp).args(["-rawin","-in"]).arg(&mp).arg("-sigfile").arg(&sp).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
 for p in [&kp,&sp,&mp]{fs::remove_file(p)?;}
 if !status.success(){return Ok(Obs::Invalid)}
 Ok(Obs::Authenticated(Claim{seq,cp:p[3].to_string(),env:p[4].to_string()}))
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=13||!a[3..5].iter().all(|s|digest(s))||!(0..4).all(|i|digest(&a[6+i*2]))||(0..4).any(|i|(i+1..4).any(|j|a[6+i*2]==a[6+j*2])){return Err(bad())}
 let state:u64=a[1].parse().map_err(|_|bad())?;let high:u64=a[2].parse().map_err(|_|bad())?;
 if state.to_string()!=a[1]||high.to_string()!=a[2]{return Err(bad())}
 use std::os::unix::fs::DirBuilderExt;
 let scratch=std::env::temp_dir().join(format!("photon16-ea005-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&scratch)?;
 let result=(||->io::Result<()>{
 let mut unavailable=0u8;let mut invalid=0u8;let mut authenticated=0u8;let mut matched=0u8;let mut claims=Vec::new();
 for i in 0..4{match acquire(Path::new(&a[5+i*2]),i+1,&a[6+i*2],&scratch)?{
 Obs::Unavailable=>unavailable|=1<<i,Obs::Invalid=>invalid|=1<<i,Obs::Authenticated(c)=>{authenticated|=1<<i;if c.seq==state&&c.cp==a[3]&&c.env==a[4]{matched|=1<<i}claims.push(c);}
 }}
 let conflict=claims.iter().any(|x|claims.iter().any(|y|x!=y));
 let unanimous=matched==15&&state==high;
 let class=if conflict{"AUTHENTICATED_CONFLICT"}else if state!=high{"LOCAL_POINTER_MISMATCH"}else if unavailable!=0||invalid!=0{"INCOMPLETE_EVIDENCE"}else if unanimous{"UNANIMOUS_MATCH"}else{"AUTHENTICATED_DIVERGENCE"};
 println!("RECONCILIATION {class} UNAVAILABLE {unavailable} INVALID {invalid} AUTHENTICATED {authenticated} MATCHED {matched} CONFLICT {} UNANIMOUS {} OBSERVATION_ONLY AUTHORITY_HOLD",u8::from(conflict),u8::from(unanimous));Ok(())
 })();let cleanup=fs::remove_dir_all(&scratch);result?;cleanup?;Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
