//! SC-006 portable advisory continuity gate. No evidence authentication. .dlw
#[no_mangle]
pub extern "C" fn sc_gate(old:u64,new:u64,high:u64,current:u64,a0:u64,a1:u64,a2:u64,a3:u64,b0:u64,b1:u64,b2:u64,b3:u64,h0:u64,h1:u64,h2:u64,h3:u64)->u32{
 let a=[a0,a1,a2,a3];let b=[b0,b1,b2,b3];let h=[h0,h1,h2,h3];
 let mut flags=0;
 if new<=old{flags|=1;}
 if new>current{flags|=2;}
 if old!=high{flags|=4;}
 if a!=b{flags|=8;}
 if a!=h{flags|=16;}
 flags
}
