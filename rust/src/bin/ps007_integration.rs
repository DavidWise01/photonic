#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../persistent_resource_journal.rs"]mod persistent_resource_journal;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../session_reset_fence.rs"]mod session_reset_fence;
#[path="../session_transaction.rs"]mod session_transaction;
#[path="../process_observation.rs"]mod process_observation;
use persistent_resource_journal::{Journal,Event};
use bounded_resource_history::History;
use session_transaction::Transaction;
use process_observation::{capture,observe,Observation};
use std::{fs,path::Path,process::Command};
fn main(){
 let root=std::env::args().nth(1).unwrap();let root=Path::new(&root);
 for d in ["claims","records","highwater","transactions"]{fs::create_dir_all(root.join(d)).unwrap();}
 let mut checks=0;
 for _ in 0..32{
 let mut tx=Transaction::begin(root,0).unwrap();let k=tx.session.allocate(0).unwrap();
 let mut j=Journal::open(&root.join("records")).unwrap();j.append(Event::Admit(k,13312)).unwrap();
 let mut p=Command::new("sleep").arg("60").spawn().unwrap();let id=capture(p.id()).unwrap();
 assert_eq!(observe(&id),Observation::Matching);checks+=1;
 let mut stale=id.clone();stale.start=stale.start.checked_add(1).unwrap();
 assert_eq!(observe(&stale),Observation::IdentityMismatch);checks+=1;
 p.kill().unwrap();p.wait().unwrap();assert!(matches!(observe(&id),Observation::NotVisible|Observation::IdentityMismatch));checks+=1;
 assert!(Transaction::begin(root,0).is_err());assert!(session_reset_fence::claim(root).is_err());checks+=2;
 assert!(j.append(Event::SimulatedReturn(k)).is_err());checks+=1;
 j.append(Event::Cancel(k)).unwrap();
 assert!(session_reset_fence::claim(root).is_err());checks+=1;
 j.append(Event::SimulatedObservation(k)).unwrap();
 assert!(session_reset_fence::claim(root).is_err());checks+=1;
 let h=History::replay(&root.join("records")).unwrap();
 assert_eq!(h.reserved,13312);assert_eq!(h.reserved,j.state().reserved);assert!(h.conserved());checks+=3;
 j.append(Event::SimulatedReturn(k)).unwrap();assert!(j.append(Event::SimulatedReturn(k)).is_err());checks+=1;
 let h=History::replay(&root.join("records")).unwrap();
 assert_eq!(h.reserved,0);assert_eq!(h.admitted,j.state().admitted);assert_eq!(h.returned,j.state().returned);assert!(h.conserved());checks+=4;
 tx.close(root).unwrap();
 }
 let h=History::replay(&root.join("records")).unwrap();assert_eq!(h.records,128);checks+=1;
 let bad=root.join("records").join(format!("record-{:020}",129));fs::write(&bad,b"partial").unwrap();
 assert!(History::replay(&root.join("records")).is_err());assert!(session_reset_fence::claim(root).is_err());assert_eq!(fs::read(&bad).unwrap(),b"partial");checks+=3;
 println!("{{\"sessions\":32,\"validRecords\":128,\"checks\":{checks},\"authority\":\"HOLD\"}}");
}
