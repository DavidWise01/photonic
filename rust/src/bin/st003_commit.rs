//! ST-003 cooperative local publication; interruption recovery unqualified. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"commit denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(d:&str,s:&str)->String{portable_sha256::sha256(format!("{d}\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn save(p:&Path,s:&str)->io::Result<()>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(s.as_bytes())?;f.sync_all()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=5||!a[2..].iter().all(|x|digest(x)){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let state=read(&root.join("state"),256)?;if hash("PHOTON16-ST002-STATE",&state)!=a[2]{return Err(bad())}
 let st:Vec<_>=state.split('\n').collect();if st.len()!=4||st[0]!="ST002-STATE-V1"||!digest(st[2])||!st[3].is_empty(){return Err(bad())}
 let old=num(st[1])?;if (old==0)!=(st[2]=="0".repeat(64)){return Err(bad())}
 let pending=root.join("intent.pending");let intent=read(&pending,1280)?;if hash("PHOTON16-ST002-INTENT",&intent)!=a[3]{return Err(bad())}
 let mut parts=intent.splitn(4,'\n');if parts.next()!=Some("ST002-INTENT-V1")||parts.next()!=Some(a[2].as_str()){return Err(bad())}
 let bp=parts.next().ok_or_else(bad)?;let batch=parts.next().ok_or_else(bad)?;if !digest(bp)||batch.len()>1024||hash("PHOTON16-ST001-BATCH",batch)!=bp{return Err(bad())}
 let b:Vec<_>=batch.split('\n').collect();if b.len()!=8||b[0]!="PHOTON16-ST001-V1"||b[1]!=st[2]||old.checked_add(1)!=Some(num(b[2])?)||b[3]!=a[4]||!b[7].is_empty()||!b[4..7].iter().all(|x|*x=="unavailable"||*x=="invalid"||digest(x)){return Err(bad())}
 let seq=num(b[2])?;let evidence=root.join(format!("observation-{seq:020}"));let next=root.join("state.pending");let used=root.join(format!("used-{}",a[4]));
 // Preflight ordinary collisions; create_new remains the definitive check.
 for p in [&evidence,&next,&used]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 let successor=format!("ST002-STATE-V1\n{seq}\n{bp}\n");
 // Durable preparation records precede atomic visibility of the state pointer.
 save(&evidence,&intent)?;save(&used,&format!("ST003-USED-V1\n{seq}\n{}\n",a[3]))?;save(&next,&successor)?;fs::File::open(root)?.sync_all()?;
 fs::rename(&next,root.join("state"))?;fs::File::open(root)?.sync_all()?;
 fs::remove_file(&pending)?;fs::File::open(root)?.sync_all()?;
 println!("COMMITTED {seq} {} EVIDENCE_RETAINED RECOVERY_UNVERIFIED AUTHORITY_HOLD",hash("PHOTON16-ST002-STATE",&successor));Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
