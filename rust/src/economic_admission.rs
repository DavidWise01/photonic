//! CE-005 deterministic observation-only routing; estimates, not reservations. .dlw
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Scope{Historical,Current}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Route{Pinned,Indexed,Streaming,Hold}
pub struct Request{pub scope:Scope,pub pin_accepted:bool,pub index_bytes:u64,pub records:u64,pub identities:u64,pub read_budget:u64,pub scratch_budget:u64}
pub fn select(r:&Request)->Route{
 if r.records==0||r.identities==0||r.identities>r.records{return Route::Hold}
 if r.scope==Scope::Historical&&r.pin_accepted&&r.index_bytes>0&&r.index_bytes<=1048576&&r.read_budget>=1{return Route::Pinned}
 // Estimated separate-file allocation: 4096 bytes per identity plus a directory allowance.
 let scratch=r.identities.checked_mul(4096).and_then(|v|v.checked_add(16384));
 if r.read_budget>=r.records&&scratch.is_some_and(|v|v<=r.scratch_budget){return Route::Indexed}
 // Conservative worst-case bound: full read plus every admission scanning all previous records.
 let reads=r.records.checked_mul(r.identities).and_then(|v|v.checked_add(r.records));
 if reads.is_some_and(|v|v<=r.read_budget){Route::Streaming}else{Route::Hold}
}
#[cfg(test)]mod tests{use super::*;
#[test]fn scope_and_budget(){for records in [1,32,256,1024,u64::MAX]{for identities in [0,1,8,256,u64::MAX]{for scope in [Scope::Historical,Scope::Current]{for pin in [false,true]{for index_bytes in [0,1,1048576,1048577]{for read_budget in [0,1,32,1024,u64::MAX]{for scratch_budget in [0,16384,1048576,u64::MAX]{let r=Request{scope,pin_accepted:pin,index_bytes,records,identities,read_budget,scratch_budget};let route=select(&r);assert_eq!(route,select(&r));if records==0||identities==0||identities>records{assert_eq!(route,Route::Hold);continue}match route{Route::Pinned=>{assert_eq!(scope,Scope::Historical);assert!(pin&&index_bytes>0&&index_bytes<=1048576&&read_budget>=1)},Route::Indexed=>{assert!(read_budget>=records);assert!((identities as u128)*4096+16384<=scratch_budget as u128)},Route::Streaming=>assert!((records as u128)*(identities as u128)+records as u128<=read_budget as u128),Route::Hold=>{assert!(!(scope==Scope::Historical&&pin&&index_bytes>0&&index_bytes<=1048576&&read_budget>=1));assert!(!(read_budget>=records&&(identities as u128)*4096+16384<=scratch_budget as u128));assert!((records as u128)*(identities as u128)+records as u128>read_budget as u128);}}}}}}}}}
#[test]fn explicit_priority(){let mut r=Request{scope:Scope::Historical,pin_accepted:true,index_bytes:35454,records:1024,identities:256,read_budget:1024,scratch_budget:2000000};assert_eq!(select(&r),Route::Pinned);r.scope=Scope::Current;assert_eq!(select(&r),Route::Indexed);r.scratch_budget=0;assert_eq!(select(&r),Route::Hold);r.read_budget=300000;assert_eq!(select(&r),Route::Streaming);}
}
