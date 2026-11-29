#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
use std::io;
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();let bad=||io::Error::new(io::ErrorKind::InvalidInput,"epoch arguments");if a.len()<2{return Err(bad())}
 let mut j=multiepoch_request_journal::Journal::open(std::path::Path::new(&a[1]))?;
 match a.len(){2=>{},7 if a[2]=="A"=>{let(r,new)=j.admit(&a[3],a[4].parse().map_err(|_|bad())?,a[5].parse().map_err(|_|bad())?,a[6].parse().map_err(|_|bad())?)?;println!("{} {} {} {} {} {} {} {}",if new{"ISSUED"}else{"REPLAY"},r.id,r.epoch,r.allocation,r.worker,r.generation,r.seq,r.digest);},4=>{j.lifecycle(&a[3],&a[2])?;},_=>return Err(bad())}
 let h=j.state();println!("STATE {} {} {} {} {} AUTHORITY_HOLD",h.records,h.epoch,h.reserved,h.active(),j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
