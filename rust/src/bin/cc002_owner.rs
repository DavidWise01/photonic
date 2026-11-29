#[path="../custody_lock.rs"]mod custody_lock;
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../chained_resource_journal.rs"]mod chained_resource_journal;
use std::{path::Path,io::{self,Write}};
fn main(){let a:Vec<_>=std::env::args().collect();let root=Path::new(&a[1]);let _guard=match custody_lock::CustodyLock::acquire(root){Ok(g)=>g,Err(e)=>{eprintln!("{e}");std::process::exit(1)}};
 match a[2].as_str(){"hold"=>{println!("LOCKED");io::stdout().flush().unwrap();std::thread::sleep(std::time::Duration::from_secs(60));},"probe"=>println!("LOCKED"),"seal"=>{let (n,h)=chained_resource_journal::seal(&root.join("records"),&root.join("chain")).unwrap();println!("{n} {h}");},"verify"=>{let (n,h)=chained_resource_journal::verify(&root.join("records"),&root.join("chain")).unwrap();println!("{n} {h}");},_=>std::process::exit(2)}
}
