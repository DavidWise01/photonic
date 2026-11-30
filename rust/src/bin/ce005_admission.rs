//! CE-005 policy CLI; never executes selected observer. .dlw
#[path="../economic_admission.rs"]mod economic_admission;
use economic_admission::*;
fn run()->Option<()>{
let a:Vec<_>=std::env::args().collect();if a.len()!=8{return None}
let scope=match a[1].as_str(){"historical"=>Scope::Historical,"current"=>Scope::Current,_=>return None};let pin_accepted=match a[2].as_str(){"accepted"=>true,"absent"=>false,_=>return None};
let r=Request{scope,pin_accepted,index_bytes:a[3].parse().ok()?,records:a[4].parse().ok()?,identities:a[5].parse().ok()?,read_budget:a[6].parse().ok()?,scratch_budget:a[7].parse().ok()?};
println!("ROUTE {:?} SCOPE {:?} ESTIMATES_ONLY NO_EXECUTION AUTHORITY_HOLD",select(&r),scope);Some(())}
fn main(){if run().is_none(){eprintln!("invalid economic request");std::process::exit(1)}}
