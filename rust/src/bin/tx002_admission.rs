#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod checkpoint_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../transactional_resource_journal.rs"]mod transactional_resource_journal;
use std::io::{self,BufRead};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"request denied")}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();let mut j=transactional_resource_journal::Journal::open(std::path::Path::new(&a[1]))?;
 for line in io::stdin().lock().lines(){let line=line?;let p:Vec<_>=line.split_whitespace().collect();let seq=j.state().records.checked_add(1).ok_or_else(bad)?;
 let result=(||->io::Result<String>{
 if p.len()==3&&p[0]=="A"{let b=p[2].parse().map_err(|_|bad())?;let k=j.state().propose(p[1].parse().map_err(|_|bad())?,b)?;
 j.append(&format!("{seq} A {} {} {} {} {b}\n",k.epoch,k.allocation,k.worker,k.generation))?;
 Ok(format!("ISSUED {} {} {} {}",k.epoch,k.allocation,k.worker,k.generation))
 }else if p.len()==5&&["C","O","R"].contains(&p[0]){j.append(&format!("{seq} {} {} {} {} {} 0\n",p[0],p[1],p[2],p[3],p[4]))?;Ok("COMMITTED".into())}else{Err(bad())}
 })();
 match result{Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("{e}");return Err(e)}}
 }
 let h=j.state();println!("STATE {} {} {} {} {} AUTHORITY_HOLD",h.records,h.reserved,h.admitted,h.returned,j.head());Ok(())
}
fn main(){if run().is_err(){std::process::exit(1)}}
