#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../chained_resource_journal.rs"]mod chained_resource_journal;
#[path="../custody_lock.rs"]mod custody_lock;
use std::path::Path;
fn run()->std::io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=6&&a.len()!=7{return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"command root archive public checkpoint-dir [private]"))}
 let root=Path::new(&a[2]);let _guard=custody_lock::CustodyLock::acquire(root)?;
 let h=bounded_resource_history::History::replay(&root.join("records"))?;
 let (count,head)=chained_resource_journal::verify(&root.join("records"),&root.join("chain"))?;
 if count!=h.records{return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"count"))}
 let p=signed_resource_checkpoint::payload(&a[3],h.epoch,count,&head)?;
 let out=Path::new(&a[5]);let public=Path::new(&a[4]);
 match a[1].as_str(){"sign" if a.len()==7=>signed_resource_checkpoint::sign(out,Path::new(&a[6]),public,&p)?,"verify" if a.len()==6=>signed_resource_checkpoint::verify(out,public,&p)?,_=>return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"command"))}
 println!("SIGNATURE_VALID TRUST_UNESTABLISHED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
