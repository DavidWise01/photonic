//! MH-002 commitment-bound dual-directory publication; historical executables remain outside boundary. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../transaction_retention.rs"]mod retention;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"guarded commitment denied")}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn save(p:&Path,s:&str)->io::Result<()>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(s.as_bytes())?;f.sync_all()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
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
 let a:Vec<_>=std::env::args().collect();if a.len()!=7{return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let custody=Path::new(&a[6]);let r=fs::canonicalize(root)?;let c=fs::canonicalize(custody)?;if r.starts_with(&c)||c.starts_with(&r){return Err(bad())}
 let _custody=custody_lock::CustodyLock::acquire(custody)?;
 match fs::symlink_metadata(custody.join("highwater.pending")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 match fs::symlink_metadata(custody.join("commit.pending")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 let i=inventory::scan(root)?;if i.staged==0{return Err(bad())}
 let (k,_)=verify(root,Path::new(&a[4]),&a[5],i.records)?;if k!=i.records{return Err(bad())}
 if read(&custody.join("highwater"),256)?!=format!("SC005-HIGHWATER-V1\n{k}\n{}\n",a[5]){return Err(bad())}
 let pending=root.join("intent.pending");let intent=read(&pending,1280)?;if intent.len() as u64!=i.staged{return Err(bad())}
 let ip=inventory::hash("PHOTON16-ST002-INTENT",&intent);
 let (d,peak)=retention::admit(i.retained,i.staged,i.records,i.staged);if d!=retention::Decision::Admit{return Err(bad())}
 let envelope=format!("SA002-RESERVATION-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",i.state_pin,i.inventory_pin,ip,i.retained,i.staged,i.records,retention::MAX_BYTES,retention::MAX_RECORDS,peak);
 let rp=inventory::hash("PHOTON16-SA002-RESERVATION",&envelope);
 let reservation=Path::new(&a[2]);if fs::canonicalize(reservation)?.starts_with(fs::canonicalize(root)?)||rp!=a[3]||read(reservation,1024)?!=envelope{return Err(bad())}
 // Reconstruct publication fields from already validated canonical intent.
 let p:Vec<_>=intent.split('\n').collect();if p.len()!=11{return Err(bad())}
 let bp=p[2];let nonce=p[6];let seq=i.records.checked_add(1).ok_or_else(bad)?;
 let successor=format!("ST002-STATE-V1\n{seq}\n{bp}\n");
 let marker=format!("ST003-USED-V1\n{seq}\n{ip}\n");
 if marker.len()>100||successor.len()>101{return Err(bad())}
 let evidence=root.join(format!("observation-{seq:020}"));let used=root.join(format!("used-{nonce}"));let next=root.join("state.pending");
 for p in [&evidence,&used,&next]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 // Compute the exact next clean checkpoint before any publication.
 let mut commitments=String::new();
 for n in 1..=i.records{
 let old=read(&root.join(format!("observation-{n:020}")),1280)?;
 commitments.push_str(&format!("{n} {}\n",inventory::hash("PHOTON16-ST002-INTENT",&old)));
 }
 commitments.push_str(&format!("{seq} {ip}\n"));
 let old_state=read(&root.join("state"),256)?;
 let retained=i.retained.checked_sub(old_state.len() as u64).and_then(|v|v.checked_add((successor.len()+intent.len()+marker.len()) as u64)).ok_or_else(bad)?;
 let sp=inventory::hash("PHOTON16-ST002-STATE",&successor);
 let iv=inventory::hash("PHOTON16-SA001-INVENTORY",&format!("{sp}\n{seq}\n{retained}\n0\n-\n{commitments}"));
 let checkpoint=format!("SC001-CHECKPOINT-V1\n{}\n{seq}\n{sp}\n{iv}\n{retained}\n",a[5]);
 let cp=inventory::hash("PHOTON16-SC001-CHECKPOINT",&checkpoint);
 let journal=format!("MH002-COMMIT-V1\n{k}\n{}\n{seq}\n{cp}\n{ip}\n{rp}\n{sp}\n{iv}\n{retained}\n",a[5]);
 let receipt=custody.join(format!("transition-{seq:020}"));
 let cpfile=custody.join(format!("checkpoint-{seq:020}"));
 let jpending=custody.join("commit.pending");
 let hpending=custody.join("highwater.pending");
 for p in [&receipt,&cpfile]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 save(&jpending,&journal)?;fs::File::open(custody)?.sync_all()?;
 save(&cpfile,&checkpoint)?;
 save(&hpending,&format!("SC005-HIGHWATER-V1\n{seq}\n{cp}\n"))?;
 fs::File::open(custody)?.sync_all()?;
 save(&evidence,&intent)?;save(&used,&marker)?;save(&next,&successor)?;fs::File::open(root)?.sync_all()?;
 fs::rename(&next,root.join("state"))?;fs::File::open(root)?.sync_all()?;
 fs::remove_file(&pending)?;fs::File::open(root)?.sync_all()?;
 let final_i=inventory::scan(root)?;
 if final_i.staged!=0||final_i.records!=seq||final_i.state_pin!=sp||final_i.inventory_pin!=iv||final_i.retained!=retained{return Err(bad())}
 fs::rename(&hpending,custody.join("highwater"))?;fs::File::open(custody)?.sync_all()?;
 // Retain the journal under its immutable per-sequence name; never overwrite.
 fs::hard_link(&jpending,&receipt)?;fs::File::open(custody)?.sync_all()?;
 fs::remove_file(&jpending)?;fs::File::open(custody)?.sync_all()?;
 println!("BOUND_COMMIT {seq} {sp} CHECKPOINT {cp} RESERVATION {rp} PEAK {peak} RECOVERY_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
