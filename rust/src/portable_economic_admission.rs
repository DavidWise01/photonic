//! CE-006 portable admission ABI; shared native policy; no observer execution. .dlw
#[path="economic_admission.rs"]mod economic_admission;
use economic_admission::*;
#[no_mangle]pub extern "C" fn ce_select(scope:u32,pin:u32,index_bytes:u64,records:u64,identities:u64,read_budget:u64,scratch_budget:u64)->u32{
 let scope=match scope{0=>Scope::Historical,1=>Scope::Current,_=>return 0};
 let pin_accepted=match pin{0=>false,1=>true,_=>return 0};
 match select(&Request{scope,pin_accepted,index_bytes,records,identities,read_budget,scratch_budget}){Route::Hold=>0,Route::Pinned=>1,Route::Indexed=>2,Route::Streaming=>3}
}
