//! AT-003 cooperative local high-water advancement; externally provisioned starting state. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"successor denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len()>1024{return Err(bad())}Ok(s)}
struct Envelope<'a>{archive:&'a str,prev:&'a str,seq:u64,head:&'a str,checkpoint:&'a str}
fn parse(s:&str)->io::Result<Envelope<'_>>{let p:Vec<_>=s.split('\n').collect();if p.len()!=7||p[0]!="PHOTON16-AT001-V1"||!p[6].is_empty()||!token(p[1])||!digest(p[2])||!digest(p[4])||!digest(p[5]){return Err(bad())}
let seq:u64=p[3].parse().map_err(|_|bad())?;if seq==0||seq%4!=0||seq.to_string()!=p[3]{return Err(bad())}Ok(Envelope{archive:p[1],prev:p[2],seq,head:p[4],checkpoint:p[5]})}
fn pin(s:&str)->String{hash(format!("PHOTON16-AT001-ANCHOR\0{s}").as_bytes())}
#[path="../custody_lock.rs"]mod custody_lock;
use std::io::Write;
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=6{return Err(bad())}
 let dir=Path::new(&a[1]);let _guard=custody_lock::CustodyLock::acquire(dir)?;
 let state=dir.join("highwater");let old=read(Path::new(&a[2]))?;let next=read(Path::new(&a[4]))?;
 if !digest(&a[3])||!digest(&a[5])||pin(&old)!=a[3]||pin(&next)!=a[5]{return Err(bad())}
 let p=parse(&old)?;let n=parse(&next)?;
 if n.archive!=p.archive||n.prev!=a[3]||n.seq<=p.seq||n.head==p.head||n.checkpoint==p.checkpoint{return Err(bad())}
 let expected=format!("AT003-V1\n{}\n{}\n{}\n",p.archive,p.seq,a[3]);
 if read(&state)?!=expected{return Err(bad())}
 let replacement=format!("AT003-V1\n{}\n{}\n{}\n",n.archive,n.seq,a[5]);
 let pending=dir.join("highwater.pending");let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&pending)?;
 file.write_all(replacement.as_bytes())?;file.sync_all()?;drop(file);
 fs::rename(&pending,&state)?;fs::File::open(dir)?.sync_all()?;
 println!("HIGHWATER_ADVANCED {} {} {} LOCAL_STATE_ONLY CUSTODY_UNVERIFIED AUTHORITY_HOLD",n.archive,n.seq,a[5]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
