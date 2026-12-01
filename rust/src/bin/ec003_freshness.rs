//! EC-003 local challenge consumption and supplied-clock freshness. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"freshness denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn hash(s:&str)->String{portable_sha256::sha256(format!("PHOTON16-EC001-RECEIPT\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=7||!digest(&a[3])||!digest(&a[4]){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let receipt=read(Path::new(&a[2]),1024)?;let p:Vec<_>=receipt.split('\n').collect();
 if p.len()!=8||p[0]!="PHOTON16-EC001-V1"||!token(p[1])||!p[7].is_empty()||![p[3],p[4],p[5]].iter().all(|v|digest(v))||p[5]!=a[4]||hash(&receipt)!=a[3]{return Err(bad())}
 let seq=num(p[2])?;if seq==0||seq%4!=0{return Err(bad())}
 let issued=num(p[6])?;let now=num(&a[5])?;let ttl=num(&a[6])?;
 if issued==0||ttl==0||ttl>3600||now.checked_sub(issued).ok_or_else(bad)?>ttl{return Err(bad())}
 // Starting clock floor must be explicitly provisioned, never silently reset.
 let floor_path=root.join("clock.floor");let floor_text=read(&floor_path,32)?;
 let floor=num(floor_text.strip_suffix('\n').ok_or_else(bad)?)?;
 if now<floor{return Err(bad())}
 // Advance the floor before consuming the challenge: conservative denial on interruption.
 let pending=root.join("clock.pending");let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&pending)?;
 writeln!(f,"{now}")?;f.sync_all()?;drop(f);fs::rename(&pending,&floor_path)?;fs::File::open(root)?.sync_all()?;
 let used=root.join(format!("used-{}",a[4]));let mut f=fs::OpenOptions::new().create_new(true).write(true).open(used)?;
 writeln!(f,"EC003-V1\n{}\n{}\n{}",a[3],issued,now)?;f.sync_all()?;fs::File::open(root)?.sync_all()?;
 println!("CHALLENGE_CONSUMED {} AGE {} LOCAL_CLOCK_ONLY ISSUER_UNVERIFIED AUTHORITY_HOLD",a[4],now-issued);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
