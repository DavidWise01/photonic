#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
use bounded_resource_history::History;
fn main(){let root=std::env::args().nth(1).unwrap();let h=History::replay(std::path::Path::new(&root)).expect("bounded replay");assert!(h.conserved());println!("{} {} {} {} {} {} {} {}",h.records,h.epoch,h.active(),h.reserved,h.admitted,h.returned,h.allocated,h.released);}
