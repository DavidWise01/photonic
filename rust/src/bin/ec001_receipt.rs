//! EC-001 canonical external receipt comparison. No custody or clock authority. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"receipt denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn number(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(s:&str)->String{portable_sha256::sha256(format!("PHOTON16-EC001-RECEIPT\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len()>1024{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=8{return Err(bad())}
 let s=read(Path::new(&a[1]))?;let p:Vec<_>=s.split('\n').collect();
 // Domain, archive, sequence, anchor, roster, nonce, issued-at, empty.
 if p.len()!=8||p[0]!="PHOTON16-EC001-V1"||!p[7].is_empty()||!token(p[1])||p[1]!=a[2]||![p[3],p[4],p[5],&a[7]].iter().all(|x|digest(x)){return Err(bad())}
 let seq=number(p[2])?;let minimum=number(&a[3])?;let issued=number(p[6])?;
 if seq==0||seq%4!=0||seq<minimum||p[3]!=a[4]||p[4]!=a[5]||p[5]!=a[6]||issued==0||hash(&s)!=a[7]{return Err(bad())}
 println!("RECEIPT_MATCH {} {} {} ISSUED {} FRESHNESS_UNVERIFIED PROVENANCE_UNVERIFIED AUTHORITY_HOLD",p[1],seq,a[7],issued);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
