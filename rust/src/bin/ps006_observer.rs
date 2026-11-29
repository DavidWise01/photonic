#[path="../process_observation.rs"]mod process_observation;
use process_observation::{capture,observe,ProcessIdentity};
fn main(){let a:Vec<_>=std::env::args().collect();match a[1].as_str(){"capture"=>{let k=capture(a[2].parse().unwrap()).unwrap();println!("{} {} {} {}",k.boot,k.namespace,k.pid,k.start)},"observe"=>{let k=ProcessIdentity{boot:a[2].clone(),namespace:a[3].clone(),pid:a[4].parse().unwrap(),start:a[5].parse().unwrap()};println!("{:?}",observe(&k));},_=>std::process::exit(2)}}
