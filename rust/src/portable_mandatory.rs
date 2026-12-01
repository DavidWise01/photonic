//! MH-006 portable advisory enforcement and interruption classification. .dlw
#[no_mangle]
pub extern "C" fn mh_gate(gates:u32,a0:u64,a1:u64,a2:u64,a3:u64,b0:u64,b1:u64,b2:u64,b3:u64)->u32{
 if gates>31{return 128}
 let mut denied=31^gates;
 if [a0,a1,a2,a3]!=[b0,b1,b2,b3]{denied|=32;}
 denied
}
#[no_mangle]
pub extern "C" fn mh_classify(state:u32,high:u32,mask:u32)->u32{
 if state>1||high>1||mask>255{return 255}
 match (state,high,mask){
 (0,0,8)=>1,(0,0,9)=>2,(0,0,11)=>3,(0,0,15)=>4,(0,0,31)=>5,(0,0,63)=>6,(0,0,127)=>7,
 (1,0,63)=>8,(1,0,55)=>9,(1,1,51)=>10,(1,1,179)=>11,(1,1,178)=>12,_=>0}
}
