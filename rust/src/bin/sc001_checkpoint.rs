//! SC-001 canonical clean-state checkpoint; fixed reference, not independent custody. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"checkpoint denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()<5||!digest(&a[4]){return Err(bad())}
 let root=Path::new(&a[2]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let out=Path::new(&a[3]);let parent=out.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
 if fs::canonicalize(parent)?.starts_with(fs::canonicalize(root)?){return Err(bad())}
 let i=inventory::scan(root)?;if i.staged!=0{return Err(bad())}
 let envelope=format!("SC001-CHECKPOINT-V1\n{}\n{}\n{}\n{}\n{}\n",a[4],i.records,i.state_pin,i.inventory_pin,i.retained);
 let pin=inventory::hash("PHOTON16-SC001-CHECKPOINT",&envelope);
 match a[1].as_str(){
 "issue" if a.len()==5=>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(out)?;f.write_all(envelope.as_bytes())?;f.sync_all()?;fs::File::open(parent)?.sync_all()?;println!("CHECKPOINT_ISSUED {} {pin} PREDECESSOR_UNVERIFIED AUTHORITY_HOLD",i.records);},
 "verify" if a.len()==6=>{if pin!=a[5]||read(out)?!=envelope{return Err(bad())}println!("CHECKPOINT_MATCH {} {pin} PREDECESSOR_UNVERIFIED AUTHORITY_HOLD",i.records);},
 _=>return Err(bad())}
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
