//! EA-001 canonical external anchor comparison; no remote acquisition. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"external anchor denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-EA001-ANCHOR\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=8||!a[4..8].iter().all(|s|digest(s)){return Err(bad())}
 let d=&a[2];if d.is_empty()||d.len()>32||!d.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'){return Err(bad())}
 let n:u64=a[3].parse().map_err(|_|bad())?;if n.to_string()!=a[3]||n==0{return Err(bad())}
 let zero="0".repeat(64);if a[4]==zero||a[5]==zero||(n==1)!=(a[6]==zero){return Err(bad())}
 let s=read(Path::new(&a[1]))?;
 let expected=format!("EA001-ANCHOR-V1\n{d}\n{n}\n{}\n{}\n{}\n",a[4],a[5],a[6]);
 if s!=expected||hash(&s)!=a[7]{return Err(bad())}
 println!("EXTERNAL_ANCHOR_MATCH {n} {} SOURCE_DECLARED ACQUISITION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[7]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
