//! ST-002 create-only local intent, no committed-state advancement. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"prepare denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(domain:&str,s:&str)->String{portable_sha256::sha256(format!("{domain}\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=6||!digest(&a[3])||!digest(&a[4])||!digest(&a[5]){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let state=read(&root.join("state"),256)?;if hash("PHOTON16-ST002-STATE",&state)!=a[3]{return Err(bad())}
 let st:Vec<_>=state.split('\n').collect();if st.len()!=4||st[0]!="ST002-STATE-V1"||!digest(st[2])||!st[3].is_empty(){return Err(bad())}
 let old=num(st[1])?;if (old==0)!=(st[2]=="0".repeat(64)){return Err(bad())}
 let batch=read(Path::new(&a[2]),1024)?;let b:Vec<_>=batch.split('\n').collect();
 if b.len()!=8||b[0]!="PHOTON16-ST001-V1"||b[1]!=st[2]||old.checked_add(1)!=Some(num(b[2])?)||b[3]!=a[5]||!b[7].is_empty()||!b[4..7].iter().all(|x|*x=="unavailable"||*x=="invalid"||digest(x))||hash("PHOTON16-ST001-BATCH",&batch)!=a[4]{return Err(bad())}
 let intent=format!("ST002-INTENT-V1\n{}\n{}\n{}",a[3],a[4],batch);
 let pin=hash("PHOTON16-ST002-INTENT",&intent);
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(root.join("intent.pending"))?;
 f.write_all(intent.as_bytes())?;f.sync_all()?;fs::File::open(root)?.sync_all()?;
 println!("PREPARED {} {} STATE_UNCHANGED AUTHENTICATION_UNVERIFIED AUTHORITY_HOLD",b[2],pin);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
