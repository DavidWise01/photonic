//! SA-003 guarded local publication. Legacy ST-003 remains outside this boundary. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../transaction_retention.rs"]mod retention;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"guarded commitment denied")}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn save(p:&Path,s:&str)->io::Result<()>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(s.as_bytes())?;f.sync_all()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=4{return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let i=inventory::scan(root)?;if i.staged==0{return Err(bad())}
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
 save(&evidence,&intent)?;save(&used,&marker)?;save(&next,&successor)?;fs::File::open(root)?.sync_all()?;
 fs::rename(&next,root.join("state"))?;fs::File::open(root)?.sync_all()?;
 fs::remove_file(&pending)?;fs::File::open(root)?.sync_all()?;
 println!("GUARDED_COMMIT {seq} {} RESERVATION {rp} PEAK {peak} RECOVERY_UNVERIFIED AUTHORITY_HOLD",inventory::hash("PHOTON16-ST002-STATE",&successor));Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
