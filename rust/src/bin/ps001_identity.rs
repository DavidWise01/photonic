#[path="../persistent_identity.rs"] mod persistent_identity;
use persistent_identity::Session;
use std::path::Path;
fn main(){let root=std::env::args().nth(1).expect("claim directory");let mut s=Session::claim(Path::new(&root)).expect("epoch claim");let mut rows=vec![];for i in 0..9{let k=s.allocate(i%3).unwrap();rows.push(format!("{}:{}:{}:{}",k.epoch,k.allocation,k.worker,k.generation));}assert!(s.allocate(3).is_none());println!("{}",rows.join(","));}
