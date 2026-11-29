#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../interrupted_request_journal.rs"]mod interrupted_request_journal;
use std::io;
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();let bad=||io::Error::new(io::ErrorKind::InvalidInput,"receipt arguments");if a.len()!=2&&a.len()!=6{return Err(bad())}
 let mut j=interrupted_request_journal::Journal::open(std::path::Path::new(&a[1]))?;
 if a.len()==6{let(r,new)=j.admit(&a[2],a[3].parse().map_err(|_|bad())?,a[4].parse().map_err(|_|bad())?,a[5].parse().map_err(|_|bad())?)?;
 println!("{} {} {} {} {} {} {} {}",if new{"ISSUED"}else{"REPLAY"},r.id,r.epoch,r.allocation,r.worker,r.generation,r.seq,r.digest);}
 println!("STATE {} {} {} AUTHORITY_HOLD",j.state().records,j.state().reserved,j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
