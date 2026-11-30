//! TA-005 policy CLI; no execution. .dlw
#[path="../temporal_amortization.rs"]mod temporal_amortization;
use temporal_amortization::*;
fn run()->Option<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=11{return None}
 let scope=match a[1].as_str(){"current"=>Scope::Current,"historical"=>Scope::Historical,"suffix"=>Scope::ConditionalSuffix,_=>return None};
 let flag=|s:&str|match s{"yes"=>Some(true),"no"=>Some(false),_=>None};
 let r=Request{scope,pin_accepted:flag(&a[2])?,clean_boundary:flag(&a[3])?,suffix:a[4].parse().ok()?,queries:a[5].parse().ok()?,fresh:a[6].parse().ok()?,prepare:a[7].parse().ok()?,reuse:a[8].parse().ok()?,renewal:a[9].parse().ok()?,budget:a[10].parse().ok()?};
 let (route,cost)=select(&r);println!("ROUTE {:?} COST {} ESTIMATES_ONLY NO_EXECUTION AUTHORITY_HOLD",route,cost);Some(())
}
fn main(){if run().is_none(){std::process::exit(1)}}
