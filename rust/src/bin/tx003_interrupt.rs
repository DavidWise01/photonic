#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod checkpoint_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../interrupted_commit_journal.rs"]mod interrupted_commit_journal;
use std::io;
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"denied")}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=3&&a.len()!=6{return Err(bad())}
 let mut j=interrupted_commit_journal::Journal::open(std::path::Path::new(&a[1]))?;
 match a[2].as_str(){
 "admit" if a.len()==6=>{let w=a[3].parse().map_err(|_|bad())?;let b=a[4].parse().map_err(|_|bad())?;let interrupt:u8=a[5].parse().map_err(|_|bad())?;if interrupt>5{return Err(bad())}
 let k=j.state().propose(w,b)?;let seq=j.state().records.checked_add(1).ok_or_else(bad)?;
 j.append(&format!("{seq} A {} {} {} {} {b}\n",k.epoch,k.allocation,k.worker,k.generation),interrupt)?;
 println!("ISSUED {} {} {} {}",k.epoch,k.allocation,k.worker,k.generation);},
 "inspect" if a.len()==3=>{},
 _=>return Err(bad())}
 let h=j.state();println!("STATE {} {} {} {} {} AUTHORITY_HOLD",h.records,h.reserved,h.admitted,h.returned,j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
