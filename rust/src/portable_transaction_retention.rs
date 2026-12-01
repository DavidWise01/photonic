//! ST-006 portable logical retention ABI. .dlw
#[path="transaction_retention.rs"]mod transaction_retention;
use transaction_retention::{admit,Decision};
#[no_mangle]pub extern "C" fn st_retention(retained:u64,staged:u64,records:u64,intent:u64)->u64{
 let (d,total)=admit(retained,staged,records,intent);
 if d==Decision::Admit{total}else{0}
}
