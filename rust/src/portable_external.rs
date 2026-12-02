//! EA-006 four-position portable advisory reconciliation; caller supplies authenticated observations. .dlw
#[derive(Clone,Copy,PartialEq,Eq)]
pub struct Claim{pub seq:u64,pub cp:[u64;4],pub env:[u64;4]}
#[derive(Clone,Copy)]
pub struct Observation{pub status:u64,pub claim:Claim}
pub fn reconcile(state:Claim,high:u64,w:[Observation;4])->u32{
 if w.iter().any(|x|x.status>2){return u32::MAX}
 let(mut unavailable,mut invalid,mut authenticated,mut matched)=(0u32,0u32,0u32,0u32);
 for(i,x)in w.iter().enumerate(){let b=1<<i;match x.status{0=>unavailable|=b,1=>invalid|=b,2=>{authenticated|=b;if x.claim==state{matched|=b}},_=>unreachable!()}}
 let mut conflict=false;for i in 0..4{for j in i+1..4{if w[i].status==2&&w[j].status==2&&w[i].claim!=w[j].claim{conflict=true}}}
 let unanimous=matched==15&&state.seq==high;
 let class=if conflict{1}else if state.seq!=high{2}else if unavailable!=0||invalid!=0{3}else if unanimous{4}else{5};
 unavailable|(invalid<<4)|(authenticated<<8)|(matched<<12)|((conflict as u32)<<16)|((unanimous as u32)<<17)|(class<<18)
}
#[no_mangle]
pub extern "C" fn ea_reconcile(s:u64,h:u64,c0:u64,c1:u64,c2:u64,c3:u64,e0:u64,e1:u64,e2:u64,e3:u64,
 t1:u64,s1:u64,a0:u64,a1:u64,a2:u64,a3:u64,b0:u64,b1:u64,b2:u64,b3:u64,
 t2:u64,s2:u64,d0:u64,d1:u64,d2:u64,d3:u64,f0:u64,f1:u64,f2:u64,f3:u64,
 t3:u64,s3:u64,g0:u64,g1:u64,g2:u64,g3:u64,j0:u64,j1:u64,j2:u64,j3:u64,
 t4:u64,s4:u64,k0:u64,k1:u64,k2:u64,k3:u64,l0:u64,l1:u64,l2:u64,l3:u64)->u32{
 reconcile(Claim{seq:s,cp:[c0,c1,c2,c3],env:[e0,e1,e2,e3]},h,[
 Observation{status:t1,claim:Claim{seq:s1,cp:[a0,a1,a2,a3],env:[b0,b1,b2,b3]}},
 Observation{status:t2,claim:Claim{seq:s2,cp:[d0,d1,d2,d3],env:[f0,f1,f2,f3]}},
 Observation{status:t3,claim:Claim{seq:s3,cp:[g0,g1,g2,g3],env:[j0,j1,j2,j3]}},
 Observation{status:t4,claim:Claim{seq:s4,cp:[k0,k1,k2,k3],env:[l0,l1,l2,l3]}}])
}
