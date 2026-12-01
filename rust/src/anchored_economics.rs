//! AT-005 advisory custody-aware cost selection. No execution authority. .dlw
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Route{Hold,Full,AnchoredReuse,AnchoredRenew}
pub fn select(scope:u32,witnesses:u32,roster:bool,anchor:bool,highwater:bool,queries:u64,fresh:u64,reuse:u64,renew:u64,witness:u64,budget:u64)->(Route,u64){
 if scope>2||witnesses!=3||!roster||!anchor||!highwater||queries==0{return(Route::Hold,0)}
 let mut best=(Route::Hold,0);
 let mut offer=|route,cost:Option<u64>|{if let Some(c)=cost.and_then(|x|x.checked_add(witness)){if c<=budget&&(best.0==Route::Hold||c<best.1){best=(route,c)}}};
 offer(Route::Full,queries.checked_mul(fresh));
 if scope==1{offer(Route::AnchoredReuse,queries.checked_mul(reuse));}
 if scope==2{offer(Route::AnchoredRenew,queries.checked_mul(reuse).and_then(|x|x.checked_add(renew)));}
 best
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn oracle(){let mut count=0;
 for scope in 0..4{for witnesses in 0..5{for roster in [false,true]{for anchor in [false,true]{for highwater in [false,true]{for queries in [0,1,96,u64::MAX]{for budget in [0,100,100000,u64::MAX]{
 let got=select(scope,witnesses,roster,anchor,highwater,queries,30,3,2,15,budget);
 let mut v=vec![(Route::Full,queries as u128*30+15)];
 if scope==1{v.push((Route::AnchoredReuse,queries as u128*3+15));}if scope==2{v.push((Route::AnchoredRenew,queries as u128*3+17));}
 let expected=if scope>2||witnesses!=3||!roster||!anchor||!highwater||queries==0{(Route::Hold,0)}else{v.into_iter().filter(|x|x.1<=budget as u128).min_by_key(|x|x.1).map(|x|(x.0,x.1 as u64)).unwrap_or((Route::Hold,0))};
 assert_eq!(got,expected);count+=1;
 }}}}}}}
 assert_eq!(count,2560);println!("AT005_CASES={count}");
 }
 #[test]fn boundaries(){assert_eq!(select(1,3,true,true,true,1,3,3,0,15,18),(Route::Full,18));assert_eq!(select(1,3,true,true,true,1,0,0,0,u64::MAX,u64::MAX),(Route::Full,u64::MAX));assert_eq!(select(2,3,true,true,true,1,1,1,u64::MAX,u64::MAX,u64::MAX),(Route::Hold,0));}
}
