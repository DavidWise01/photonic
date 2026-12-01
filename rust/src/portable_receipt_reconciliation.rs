//! EC-006 full-width witness reconciliation ABI. .dlw
#[path="receipt_reconciliation.rs"]mod receipt_reconciliation;
use receipt_reconciliation::{Observation,reconcile};
fn obs(s:u32,a:u64,b:u64,c:u64,d:u64)->Option<Observation>{match s{0=>Some(Observation::Unavailable),1=>Some(Observation::Invalid),2=>{let mut x=[0;32];for (i,v) in [a,b,c,d].iter().enumerate(){x[i*8..i*8+8].copy_from_slice(&v.to_be_bytes())}Some(Observation::Match(x))},_=>None}}
#[no_mangle]pub extern "C" fn ec_report(s1:u32,a1:u64,b1:u64,c1:u64,d1:u64,s2:u32,a2:u64,b2:u64,c2:u64,d2:u64,s3:u32,a3:u64,b3:u64,c3:u64,d3:u64)->u32{
 let (Some(x),Some(y),Some(z))=(obs(s1,a1,b1,c1,d1),obs(s2,a2,b2,c2,d2),obs(s3,a3,b3,c3,d3))else{return 1<<31};
 let r=reconcile([x,y,z]);u32::from(r.unavailable)|(u32::from(r.invalid)<<3)|(u32::from(r.matched)<<6)|((r.conflict as u32)<<9)|((r.unanimous as u32)<<10)
}
