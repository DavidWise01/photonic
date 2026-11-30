//! CE-003 compact append-only derived index; full authoritative replay on every invocation. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read,Write,BufReader,BufRead},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"compact index denied")}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=4||a[2].is_empty()||a[2].len()>64||!a[2].bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err(bad())}
 let root=Path::new(&a[1]);let index=Path::new(&a[3]);let j=multiepoch_request_journal::Journal::open(root)?;
 // Index must be outside the authoritative directory, on a cooperative trusted filesystem.
 let parent=index.parent().ok_or_else(bad)?.canonicalize()?;if parent.starts_with(root.canonicalize()?) {return Err(bad())}
 let mut existing=match fs::symlink_metadata(index){Ok(m)=>{if !m.is_file(){return Err(bad())}Some(BufReader::new(fs::File::open(index)?))},Err(e) if e.kind()==io::ErrorKind::NotFound=>None,Err(e)=>return Err(e)};
 let mut pending=Vec::new();let mut head="0".repeat(64);let mut reused=0u64;let mut added=0u64;let mut receipt=None;
 for i in 1..=j.state().records{let p=root.join("requests").join(format!("req-{i:020}"));let mut s=String::new();fs::File::open(p)?.take(453).read_to_string(&mut s)?;if s.len()>452{return Err(bad())}let (header,body)=s.split_once('\n').ok_or_else(bad)?;let (_,digest)=header.split_once(' ').ok_or_else(bad)?;let(id,line)=body.split_once('\n').ok_or_else(bad)?;let fields:Vec<_>=line.split_whitespace().collect();if fields.len()!=7{return Err(bad())}if fields[1]!="A"{continue}
 let payload=format!("{i} {id} {digest}");let next=hex(&portable_sha256::sha256(format!("PHOTON16-CE003-V1\0{head}{payload}\n").as_bytes()));let row=format!("{payload} {next}\n");
 if let Some(r)=existing.as_mut(){let mut b=Vec::new();let count=r.take(256).read_until(b'\n',&mut b)?;if count==0{existing=None;}else{if b!=row.as_bytes(){return Err(bad())}reused+=1;}}
 if existing.is_none(){pending.extend_from_slice(row.as_bytes());added+=1;}
 head=next;if id==a[2]{receipt=Some(format!("FOUND {id} {} {} {} {} {i} {digest}",fields[2],fields[3],fields[4],fields[5]));}
 }
 if let Some(r)=existing.as_mut(){if !r.fill_buf()?.is_empty(){return Err(bad())}}
 if !pending.is_empty(){let mut f=fs::OpenOptions::new().append(true).create(true).open(index)?;f.write_all(&pending)?;f.sync_all()?;fs::File::open(parent)?.sync_all()?;}
 println!("{}",receipt.unwrap_or_else(||"NOT_FOUND".into()));println!("STATE {} {} {} {} REUSED {reused} ADDED {added} INDEX_HEAD {head} AUTHORITY_HOLD",j.state().records,j.state().epoch,j.state().reserved,j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
