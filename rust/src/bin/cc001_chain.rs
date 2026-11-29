#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../chained_resource_journal.rs"]mod chained_resource_journal;
fn main(){let a:Vec<_>=std::env::args().collect();let r=std::path::Path::new(&a[2]);let c=std::path::Path::new(&a[3]);let result=match a[1].as_str(){"seal"=>chained_resource_journal::seal(r,c),"verify"=>chained_resource_journal::verify(r,c),_=>panic!("command")};match result{Ok((n,h))=>println!("{n} {h}"),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}}
