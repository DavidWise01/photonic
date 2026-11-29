#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../persistent_resource_journal.rs"]mod persistent_resource_journal;
use persistent_identity::Session;use persistent_resource_journal::{Journal,Event};
use std::{path::Path,fs};
fn main(){let root=std::env::args().nth(1).unwrap();let root=Path::new(&root);let claims=root.join("claims");let records=root.join("records");fs::create_dir_all(&claims).unwrap();fs::create_dir_all(&records).unwrap();let mut s=Session::claim(&claims).unwrap();let mut j=Journal::open(&records).unwrap();let mut checks=0;let mut keys=vec![];for (i,b) in [13312,256,3840].into_iter().enumerate(){let k=s.allocate(i as u8).unwrap();j.append(Event::Admit(k,b)).unwrap();keys.push(k);assert!(j.state().conserved());assert_eq!(j.state(),Journal::open(&records).unwrap().state());checks+=2;}
for k in keys{assert!(j.append(Event::SimulatedReturn(k)).is_err());j.append(Event::Cancel(k)).unwrap();assert!(j.append(Event::Cancel(k)).is_err());assert!(j.append(Event::SimulatedReturn(k)).is_err());j.append(Event::SimulatedObservation(k)).unwrap();j.append(Event::SimulatedReturn(k)).unwrap();assert!(j.append(Event::SimulatedReturn(k)).is_err());assert!(j.state().conserved());assert_eq!(j.state(),Journal::open(&records).unwrap().state());checks+=6;}
assert_eq!(j.state().reserved,0);println!("{} {} {}",s.epoch(),checks+1,j.state().admitted);}
