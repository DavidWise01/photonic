//! Native parity CLI for AT-006. .dlw
#[path="../anchored_economics.rs"]mod anchored_economics;
fn run()->Option<()>{
 let a:Vec<_>=std::env::args().skip(1).collect();if a.len()!=11{return None}
 let s:u32=a[0].parse().ok()?;let w:u32=a[1].parse().ok()?;
 let flags:Vec<u32>=a[2..5].iter().map(|v|v.parse()).collect::<Result<_,_>>().ok()?;
 let v:Vec<u64>=a[5..].iter().map(|v|v.parse()).collect::<Result<_,_>>().ok()?;
 if flags.iter().any(|x|*x>1){println!("0 0");return Some(())}
 let (r,c)=anchored_economics::select(s,w,flags[0]==1,flags[1]==1,flags[2]==1,v[0],v[1],v[2],v[3],v[4],v[5]);
 use anchored_economics::Route::*;println!("{} {}",match r{Hold=>0,Full=>1,AnchoredReuse=>2,AnchoredRenew=>3},c);Some(())
}
fn main(){if run().is_none(){std::process::exit(1)}}
