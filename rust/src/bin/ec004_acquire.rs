//! EC-004 bounded read-only file acquisition, not independent remote custody. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path};
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn report(source:&str,status:&str,detail:&str){println!("SOURCE {source} {status} {detail} CUSTODY_UNVERIFIED AUTHORITY_HOLD")}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=4||!token(&a[1])||!digest(&a[3]){return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid acquisition request"))}
 let source=&a[1];let p=Path::new(&a[2]);
 let metadata=match fs::symlink_metadata(p){Ok(m)=>m,Err(e)=>{report(source,"UNAVAILABLE",if e.kind()==io::ErrorKind::NotFound{"NOT_FOUND"}else{"METADATA_ERROR"});return Ok(())}};
 if !metadata.is_file(){report(source,"UNAVAILABLE","UNSUPPORTED_FILE_TYPE");return Ok(())}
 let mut b=Vec::new();let f=match fs::File::open(p){Ok(f)=>f,Err(_)=>{report(source,"UNAVAILABLE","OPEN_ERROR");return Ok(())}};
 if f.take(1025).read_to_end(&mut b).is_err(){report(source,"UNAVAILABLE","READ_ERROR");return Ok(())}
 if b.len()>1024{report(source,"UNAVAILABLE","CAP_EXCEEDED");return Ok(())}
 let mut m=b"PHOTON16-EC001-RECEIPT\0".to_vec();m.extend_from_slice(&b);let pin=hash(&m);
 let raw=hash(&b);let detail=format!("BYTES {} RAW_SHA256 {} RECEIPT_PIN {}",b.len(),raw,pin);
 report(source,if pin==a[3]{"ACQUIRED_MATCH"}else{"ACQUIRED_INVALID"},&detail);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
