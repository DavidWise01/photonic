//! TA-005 advisory temporal cost selection; scope before economy. .dlw
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Scope{Current,Historical,ConditionalSuffix}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Route{Hold,Fresh,Prepare,Reuse,Renew}
pub struct Request{pub scope:Scope,pub pin_accepted:bool,pub clean_boundary:bool,pub suffix:u64,pub queries:u64,pub fresh:u64,pub prepare:u64,pub reuse:u64,pub renewal:u64,pub budget:u64}
pub fn select(r:&Request)->(Route,u64){
 if r.queries==0{return (Route::Hold,0)}
 let mut best=(Route::Hold,0);
 let mut offer=|route, cost:Option<u64>|{if let Some(c)=cost{if c<=r.budget&&(best.0==Route::Hold||c<best.1){best=(route,c)}}};
 offer(Route::Fresh,r.queries.checked_mul(r.fresh));
 if r.scope!=Scope::Current{
  let repeated=r.queries.checked_mul(r.reuse);
  // Prepare includes local pin establishment; cost inputs are caller estimates.
  offer(Route::Prepare,repeated.and_then(|v|v.checked_add(r.prepare)));
  if r.pin_accepted&&r.clean_boundary{
   if r.suffix==0&&r.scope==Scope::Historical{offer(Route::Reuse,repeated);}
   if r.suffix>0&&r.scope==Scope::ConditionalSuffix{offer(Route::Renew,repeated.and_then(|v|v.checked_add(r.renewal)));}
  }
 }
 best
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn oracle(){
 let mut count=0;
 for scope in [Scope::Current,Scope::Historical,Scope::ConditionalSuffix]{
 for pin_accepted in [false,true]{for clean_boundary in [false,true]{for suffix in [0,4]{for queries in [0,1,96,256,u64::MAX]{for budget in [0,100,1000000,u64::MAX]{
 let r=Request{scope,pin_accepted,clean_boundary,suffix,queries,fresh:30,prepare:2352,reuse:3,renewal:2,budget};
 let mut v=vec![(Route::Fresh,queries as u128*30)];
 if scope!=Scope::Current{v.push((Route::Prepare,queries as u128*3+2352));if pin_accepted&&clean_boundary{if suffix==0&&scope==Scope::Historical{v.push((Route::Reuse,queries as u128*3));}if suffix>0&&scope==Scope::ConditionalSuffix{v.push((Route::Renew,queries as u128*3+2));}}}
 let expected=if queries==0{(Route::Hold,0)}else{v.into_iter().filter(|x|x.1<=budget as u128).min_by_key(|x|x.1).map(|x|(x.0,x.1 as u64)).unwrap_or((Route::Hold,0))};
 assert_eq!(select(&r),expected);count+=1;
 }}}}}}
 assert_eq!(count,480);println!("TA005_CASES={count}");
 }
}
