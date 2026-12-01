//! EC-005 advisory CLI; retains all original observation tokens in output. .dlw
#[path="../receipt_reconciliation.rs"]mod receipt_reconciliation;
use receipt_reconciliation::{Observation,reconcile};
fn parse(s:&str)->Option<Observation>{match s{"unavailable"=>Some(Observation::Unavailable),"invalid"=>Some(Observation::Invalid),_=>{let b=s.as_bytes();if b.len()!=64||!b.iter().all(|x|x.is_ascii_digit()||matches!(x,b'a'..=b'f')){return None}let mut d=[0;32];for i in 0..32{d[i]=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?;}Some(Observation::Match(d))}}}
fn run()->Option<()>{let a:Vec<_>=std::env::args().skip(1).collect();if a.len()!=3{return None}let r=reconcile([parse(&a[0])?,parse(&a[1])?,parse(&a[2])?]);println!("UNAVAILABLE {} INVALID {} MATCHED {} CONFLICT {} UNANIMOUS {} W1 {} W2 {} W3 {} CALLER_EVIDENCE_UNVERIFIED AUTHORITY_HOLD",r.unavailable,r.invalid,r.matched,r.conflict as u8,r.unanimous as u8,a[0],a[1],a[2]);Some(())}
fn main(){if run().is_none(){std::process::exit(1)}}
