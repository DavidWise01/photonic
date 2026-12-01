#[path="../transaction_retention.rs"]mod transaction_retention;
use transaction_retention::{admit,Decision};
fn main(){let a:Vec<_>=std::env::args().skip(1).collect();if a.len()!=4{std::process::exit(1)}let mut n=[0u64;4];for (i,s) in a.iter().enumerate(){match s.parse::<u64>(){Ok(v) if v.to_string()==*s=>n[i]=v,_=>std::process::exit(1)}}let (d,b)=admit(n[0],n[1],n[2],n[3]);println!("{} {} CALLER_INVENTORY_UNVERIFIED AUTHORITY_HOLD",if d==Decision::Admit{"ADMIT_CANDIDATE"}else{"HOLD"},b);}
