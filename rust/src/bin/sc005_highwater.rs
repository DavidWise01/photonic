//! SC-005 separately retained monotonic highwater. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"historical checkpoint denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn verify(root:&Path,file:&Path,pin:&str,current:u64)->io::Result<(u64,String)>{
 let checkpoint=read(file,1024)?;if inventory::hash("PHOTON16-SC001-CHECKPOINT",&checkpoint)!=pin{return Err(bad())}
 let c:Vec<_>=checkpoint.split('\n').collect();if c.len()!=7||c[0]!="SC001-CHECKPOINT-V1"||!digest(c[1])||!digest(c[3])||!digest(c[4])||!c[6].is_empty(){return Err(bad())}
 let k=num(c[2])?;if k>current{return Err(bad())}
 let mut state=format!("ST002-STATE-V1\n0\n{}\n","0".repeat(64));let mut retained=0u64;let mut commitments=String::new();
 // Full current scan already validates all records under the same cooperative lock.
 // Reconstruct the clean historical prefix without changing the state pointer.
 for seq in 1..=k{
 let intent=read(&root.join(format!("observation-{seq:020}")),1280)?;
 let p:Vec<_>=intent.split('\n').collect();if p.len()!=11||p[0]!="ST002-INTENT-V1"||!digest(p[2])||!digest(p[6]){return Err(bad())}
 let marker=read(&root.join(format!("used-{}",p[6])),100)?;
 let ip=inventory::hash("PHOTON16-ST002-INTENT",&intent);
 if marker!=format!("ST003-USED-V1\n{seq}\n{ip}\n"){return Err(bad())}
 retained=retained.checked_add(intent.len() as u64+marker.len() as u64).ok_or_else(bad)?;
 commitments.push_str(&format!("{seq} {ip}\n"));state=format!("ST002-STATE-V1\n{seq}\n{}\n",p[2]);
 }
 retained=retained.checked_add(state.len() as u64).ok_or_else(bad)?;
 let sp=inventory::hash("PHOTON16-ST002-STATE",&state);
 let iv=inventory::hash("PHOTON16-SA001-INVENTORY",&format!("{sp}\n{k}\n{retained}\n0\n-\n{commitments}"));
 if sp!=c[3]||iv!=c[4]||retained!=num(c[5])?{return Err(bad())}

 Ok((k,c[1].to_string()))
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=7||!digest(&a[4])||!digest(&a[6]){return Err(bad())}
 let root=Path::new(&a[1]);let custody=Path::new(&a[2]);
 let r=fs::canonicalize(root)?;let c=fs::canonicalize(custody)?;
 if r.starts_with(&c)||c.starts_with(&r){return Err(bad())}
 let _lock=custody_lock::CustodyLock::acquire(root)?;
 let _custody=custody_lock::CustodyLock::acquire(custody)?;
 let current=inventory::scan(root)?;if current.staged!=0{return Err(bad())}
 let (old,_)=verify(root,Path::new(&a[3]),&a[4],current.records)?;
 let (new,previous)=verify(root,Path::new(&a[5]),&a[6],current.records)?;
 if new<=old||previous!=a[4]{return Err(bad())}
 let high=custody.join("highwater");let pending=custody.join("highwater.pending");
 if read(&high,256)?!=format!("SC005-HIGHWATER-V1\n{old}\n{}\n",a[4]){return Err(bad())}
 let next=format!("SC005-HIGHWATER-V1\n{new}\n{}\n",a[6]);
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&pending)?;
 f.write_all(next.as_bytes())?;f.sync_all()?;fs::File::open(custody)?.sync_all()?;
 fs::rename(&pending,&high)?;fs::File::open(custody)?.sync_all()?;
 println!("HIGHWATER_ADVANCED {old} {new} {} LOCAL_CUSTODY_ONLY RECOVERY_UNVERIFIED AUTHORITY_HOLD",a[6]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
