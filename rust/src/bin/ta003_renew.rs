//! TA-003 renewal candidate: immutable prior bytes, explicit predecessor pin. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"renewal denied")}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64>cap{return Err(bad())}Ok(b)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=5{return Err(bad())}
 let root=Path::new(&a[1]);let old=read(Path::new(&a[2]),1048576)?;if old.is_empty()||hash(&old)!=a[3]||!old.ends_with(b"\n"){return Err(bad())}
 let out=Path::new(&a[4]);let parent=out.parent().ok_or_else(bad)?.canonicalize()?;if parent.starts_with(root.canonicalize()?){return Err(bad())}
 let j=multiepoch_request_journal::Journal::open(root)?;
 let mut next=Vec::new();let mut head="0".repeat(64);let mut identities=0u64;
 for i in 1..=j.state().records{
  let bytes=read(&root.join("requests").join(format!("req-{i:020}")),452)?;
  let s=std::str::from_utf8(&bytes).map_err(|_|bad())?;let (h,body)=s.split_once('\n').ok_or_else(bad)?;let (_,digest)=h.split_once(' ').ok_or_else(bad)?;let(id,line)=body.split_once('\n').ok_or_else(bad)?;let fields:Vec<_>=line.split_whitespace().collect();if fields.len()!=7{return Err(bad())}if fields[1]!="A"{continue}
  let payload=format!("{i} {id} {digest}");head=hash(format!("PHOTON16-CE003-V1\0{head}{payload}\n").as_bytes());next.extend_from_slice(format!("{payload} {head}\n").as_bytes());identities+=1;if next.len()>1048576{return Err(bad())}
 }
 if !next.starts_with(&old)||next.len()<=old.len(){return Err(bad())}
 let pin=hash(&next);let mut f=fs::OpenOptions::new().write(true).create_new(true).open(out)?;f.write_all(&next)?;f.sync_all()?;fs::File::open(parent)?.sync_all()?;
 println!("RENEWAL_CANDIDATE PREVIOUS {} NEXT {} RECORDS {} IDENTITIES {} HEAD {} AUTHORITY_HOLD",a[3],pin,j.state().records,identities,j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
