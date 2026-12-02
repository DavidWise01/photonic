//! PB-001 canonical publication receipt comparison; no consumption mutation. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"publication receipt denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-PB001-PUBLICATION\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=12||!a[4..12].iter().all(|x|digest(x)){return Err(bad())}
 let d=&a[2];if d.is_empty()||d.len()>32||!d.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'){return Err(bad())}
 let n:u64=a[3].parse().map_err(|_|bad())?;
 let zero="0".repeat(64);if n==0||n.to_string()!=a[3]||a[4..10].iter().any(|x|x==&zero)||(n==1)!=(a[10]==zero){return Err(bad())}
 let p=Path::new(&a[1]);let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}
 let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}
 let expected=format!("PB001-PUBLICATION-V1\n{}\n",a[2..11].join("\n"));
 if s!=expected||hash(&s)!=a[11]{return Err(bad())}
 println!("PUBLICATION_RECEIPT_MATCH {n} {} CONSUMPTION_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[11]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
