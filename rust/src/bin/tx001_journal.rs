#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../checkpoint_history.rs"]mod checkpoint_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../transactional_resource_journal.rs"]mod transactional_resource_journal;
use std::io::{self,BufRead};
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();let mut j=transactional_resource_journal::Journal::open(std::path::Path::new(&a[1]))?;
 if a[2]=="append"{for line in io::stdin().lock().lines(){j.append(&(line?+"\n"))?;}}else if a[2]!="inspect"{return Err(io::Error::new(io::ErrorKind::InvalidInput,"command"))}
 let h=j.state();println!("{} {} {} {} {} AUTHORITY_HOLD",h.records,h.reserved,h.admitted,h.returned,j.head());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
