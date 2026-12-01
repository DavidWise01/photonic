//! SA-002 inventory-bound reservation candidate; cooperative local consistency only. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../transaction_retention.rs"]mod retention;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"reservation denied")}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=7{return Err(bad())}
 let root=Path::new(&a[2]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 // Envelope is outside the dedicated inventory root. Reject aliases through canonical parent.
 let out=Path::new(&a[3]);let parent=out.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
 if fs::canonicalize(parent)?.starts_with(fs::canonicalize(root)?){return Err(bad())}
 let i=inventory::scan(root)?;if i.state_pin!=a[4]||i.inventory_pin!=a[5]||i.staged==0{return Err(bad())}
 let intent=read(&root.join("intent.pending"),1280)?;let ip=inventory::hash("PHOTON16-ST002-INTENT",&intent);
 if ip!=a[6]||intent.len() as u64!=i.staged{return Err(bad())}
 let (d,peak)=retention::admit(i.retained,i.staged,i.records,i.staged);if d!=retention::Decision::Admit{return Err(bad())}
 let envelope=format!("SA002-RESERVATION-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",i.state_pin,i.inventory_pin,ip,i.retained,i.staged,i.records,retention::MAX_BYTES,retention::MAX_RECORDS,peak);
 let pin=inventory::hash("PHOTON16-SA002-RESERVATION",&envelope);
 match a[1].as_str(){
 "issue"=>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(out)?;f.write_all(envelope.as_bytes())?;f.sync_all()?;fs::File::open(parent)?.sync_all()?;println!("RESERVATION_ISSUED {pin} PEAK {peak} AUTHENTICATION_UNVERIFIED AUTHORITY_HOLD");},
 "verify"=>{if read(out,1024)?!=envelope{return Err(bad())}println!("RESERVATION_MATCH {pin} PEAK {peak} AUTHENTICATION_UNVERIFIED AUTHORITY_HOLD");},
 _=>return Err(bad())}
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
