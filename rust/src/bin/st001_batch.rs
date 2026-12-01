//! ST-001 canonical observation batch; advisory, no transaction authority. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../receipt_reconciliation.rs"]mod receipt_reconciliation;
use receipt_reconciliation::{Observation,reconcile};
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"batch denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn obs(s:&str)->io::Result<Observation>{match s{"unavailable"=>Ok(Observation::Unavailable),"invalid"=>Ok(Observation::Invalid),_=>{if !digest(s){return Err(bad())}let mut d=[0;32];for i in 0..32{d[i]=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|bad())?}Ok(Observation::Match(d))}}}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(s:&str)->String{portable_sha256::sha256(format!("PHOTON16-ST001-BATCH\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len()>1024{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=6||!digest(&a[2])||!digest(&a[3])||!digest(&a[5]){return Err(bad())}
 let s=read(Path::new(&a[1]))?;let p:Vec<_>=s.split('\n').collect();
 // Domain, predecessor, sequence, challenge, W1, W2, W3, trailing newline.
 if p.len()!=8||p[0]!="PHOTON16-ST001-V1"||p[1]!=a[2]||p[3]!=a[3]||!p[7].is_empty(){return Err(bad())}
 let seq=num(p[2])?;let previous=num(&a[4])?;if previous.checked_add(1)!=Some(seq)||hash(&s)!=a[5]{return Err(bad())}
 let zero="0".repeat(64);if (previous==0)!=(p[1]==zero){return Err(bad())}
 let r=reconcile([obs(p[4])?,obs(p[5])?,obs(p[6])?]);
 println!("BATCH_MATCH {} {} UNAVAILABLE {} INVALID {} MATCHED {} CONFLICT {} UNANIMOUS {} W1 {} W2 {} W3 {} PREDECESSOR_EXISTENCE_UNVERIFIED AUTHORITY_HOLD",seq,a[5],r.unavailable,r.invalid,r.matched,r.conflict as u8,r.unanimous as u8,p[4],p[5],p[6]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
