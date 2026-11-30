//! TA-006 portable temporal policy ABI, exact u64 costs. .dlw
#[path="temporal_amortization.rs"]mod temporal_amortization;
use temporal_amortization::*;
fn decision(scope:u32,pin:u32,clean:u32,suffix:u64,queries:u64,fresh:u64,prepare:u64,reuse:u64,renewal:u64,budget:u64)->(u32,u64){
 let scope=match scope{0=>Scope::Current,1=>Scope::Historical,2=>Scope::ConditionalSuffix,_=>return(0,0)};
 if pin>1||clean>1{return(0,0)}
 let (r,c)=select(&Request{scope,pin_accepted:pin==1,clean_boundary:clean==1,suffix,queries,fresh,prepare,reuse,renewal,budget});
 (match r{Route::Hold=>0,Route::Fresh=>1,Route::Prepare=>2,Route::Reuse=>3,Route::Renew=>4},c)
}
#[no_mangle]pub extern "C" fn ta_route(s:u32,p:u32,c:u32,n:u64,q:u64,f:u64,b:u64,r:u64,w:u64,m:u64)->u32{decision(s,p,c,n,q,f,b,r,w,m).0}
#[no_mangle]pub extern "C" fn ta_cost(s:u32,p:u32,c:u32,n:u64,q:u64,f:u64,b:u64,r:u64,w:u64,m:u64)->u64{decision(s,p,c,n,q,f,b,r,w,m).1}
