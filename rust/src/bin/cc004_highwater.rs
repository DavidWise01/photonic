#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../chained_resource_journal.rs"]mod chained_resource_journal;
#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../highwater_custody.rs"]mod highwater_custody;
use std::path::Path;
fn run()->std::io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=8{return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"root anchor key archive epoch count head"))}
 let root=Path::new(&a[1]);let _guard=custody_lock::CustodyLock::acquire(root)?;
 let d=highwater_custody::compare(root,Path::new(&a[2]),Path::new(&a[3]),&a[4],a[5].parse().map_err(std::io::Error::other)?,a[6].parse().map_err(std::io::Error::other)?,&a[7])?;
 println!("{d:?} CUSTODY_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
