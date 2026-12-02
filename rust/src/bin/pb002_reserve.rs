//! PB-002 persistent publication reservation. .dlw
#[path="../portable_sha256.rs"]mod sha;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"publication receipt denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-PB001-PUBLICATION\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=13||!a[4..12].iter().all(|x|digest(x)){return Err(bad())}
 let d=&a[2];if d.is_empty()||d.len()>32||!d.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'){return Err(bad())}
 let n:u64=a[3].parse().map_err(|_|bad())?;
 let zero="0".repeat(64);if n==0||n.to_string()!=a[3]||a[4..10].iter().any(|x|x==&zero)||(n==1)!=(a[10]==zero){return Err(bad())}
 let p=Path::new(&a[1]);let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}
 let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}
 let expected=format!("PB001-PUBLICATION-V1\n{}\n",a[2..11].join("\n"));
 if s!=expected||hash(&s)!=a[11]{return Err(bad())}
 let root=Path::new(&a[12]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let ac=read(&root.join(format!("accepted-{n:020}")))?;let v:Vec<_>=ac.split('\n').collect();
 if v.len()!=6||v[0]!="EA003-ACCEPTED-V1"||v[1]!=a[4]||v[2]!=a[5]||!digest(v[3])||!v[5].is_empty(){return Err(bad())}
 let clock:u64=v[4].parse().map_err(|_|bad())?;if clock.to_string()!=v[4]{return Err(bad())}
 let high=read(&root.join("highwater"))?;let h:Vec<_>=high.split('\n').collect();
 if h.len()!=7||h[0]!="EA003-HIGHWATER-V1"||h[1]!=d||!digest(h[2])||h[3]!=a[3]||h[4]!=a[4]||h[5]!=v[4]||!h[6].is_empty(){return Err(bad())}
 if read(&root.join(format!("used-{}",v[3])))?!=format!("EA003-CONSUMED-V1\n{}\n{}\n{}\n",v[3],a[5],v[4]){return Err(bad())}
 if n>1{let old=read(&root.join(format!("publication-reserved-{:020}",n-1)))?;if hash(&old)!=a[10]{return Err(bad())}}
 for p in [root.join("highwater.pending"),root.join(format!("publication-consumed-{n:020}")),root.join(format!("publication-reserved-{n:020}"))]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 let mut out=fs::OpenOptions::new().create_new(true).write(true).open(root.join(format!("publication-reserved-{n:020}")))?;out.write_all(s.as_bytes())?;out.sync_all()?;fs::File::open(root)?.sync_all()?;
 println!("PUBLICATION_RESERVED {n} {} ACQUISITION_RECORDS_MATCH PUBLICATION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[11]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
