//! AT-006 portable anchored economic ABI. No signature verification or authority. .dlw
#[path="anchored_economics.rs"]mod anchored_economics;
use anchored_economics::{select,Route};
fn decision(s:u32,w:u32,r:u32,a:u32,h:u32,q:u64,f:u64,u:u64,n:u64,c:u64,b:u64)->(u32,u64){
 if r>1||a>1||h>1{return(0,0)}
 let (route,cost)=select(s,w,r==1,a==1,h==1,q,f,u,n,c,b);
 (match route{Route::Hold=>0,Route::Full=>1,Route::AnchoredReuse=>2,Route::AnchoredRenew=>3},cost)
}
#[no_mangle]pub extern "C" fn at_route(s:u32,w:u32,r:u32,a:u32,h:u32,q:u64,f:u64,u:u64,n:u64,c:u64,b:u64)->u32{decision(s,w,r,a,h,q,f,u,n,c,b).0}
#[no_mangle]pub extern "C" fn at_cost(s:u32,w:u32,r:u32,a:u32,h:u32,q:u64,f:u64,u:u64,n:u64,c:u64,b:u64)->u64{decision(s,w,r,a,h,q,f,u,n,c,b).1}
