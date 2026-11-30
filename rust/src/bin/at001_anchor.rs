//! AT-001 canonical anchored checkpoint envelope. Trust is supplied, not inferred. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
use std::{fs,io::{self,Read,Write},path::Path,collections::BTreeSet};
use admission_history::History;
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"anchor denied")}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn checkpoint(s:&str)->io::Result<(u64,String)>{
 let mut p=s.splitn(4,'\n');if p.next()!=Some("TA004-V1"){return Err(bad())}
 let head=p.next().ok_or_else(bad)?;if !digest(head){return Err(bad())}
 let h=History::restore(&format!("{}\n",p.next().ok_or_else(bad)?))?;
 let ids=p.next().ok_or_else(bad)?;let mut set=BTreeSet::new();
 for id in ids.lines(){if !token(id)||!set.insert(id){return Err(bad())}}
 if set.len() as u128!=h.admitted||set.iter().map(|x|format!("{x}\n")).collect::<String>()!=ids{return Err(bad())}
 Ok((h.records,head.into()))
}
fn envelope(archive:&str,prev:&str,cp:&str)->io::Result<String>{
 if !token(archive)||!digest(prev){return Err(bad())}
 let (seq,head)=checkpoint(cp)?;
 Ok(format!("PHOTON16-AT001-V1\n{archive}\n{prev}\n{seq}\n{head}\n{}\n",hash(cp.as_bytes())))
}
fn commitment(s:&str)->String{hash(format!("PHOTON16-AT001-ANCHOR\0{s}").as_bytes())}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()==6&&a[1]=="issue"{
  let cp=read(Path::new(&a[4]),1048576)?;let e=envelope(&a[2],&a[3],&cp)?;
  let out=Path::new(&a[5]);let parent=out.parent().ok_or_else(bad)?.canonicalize()?;
  let mut f=fs::OpenOptions::new().create_new(true).write(true).open(out)?;f.write_all(e.as_bytes())?;f.sync_all()?;fs::File::open(parent)?.sync_all()?;
  println!("ANCHOR_CANDIDATE {} CUSTODY_UNVERIFIED AUTHORITY_HOLD",commitment(&e));return Ok(())
 }
 if a.len()==7&&a[1]=="verify"{
  let cp=read(Path::new(&a[4]),1048576)?;let e=read(Path::new(&a[5]),1024)?;
  if !digest(&a[6])||commitment(&e)!=a[6]||envelope(&a[2],&a[3],&cp)?!=e{return Err(bad())}
  println!("ANCHOR_MATCH {} CALLER_PIN_PROVENANCE_UNVERIFIED PREFIX_BYTES_UNVERIFIED AUTHORITY_HOLD",a[6]);return Ok(())
 }
 Err(bad())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
