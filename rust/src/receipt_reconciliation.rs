//! EC-005 lossless advisory reconciliation of caller-supplied observations. .dlw
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Observation{Unavailable,Invalid,Match([u8;32])}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Report{pub unavailable:u8,pub invalid:u8,pub matched:u8,pub conflict:bool,pub unanimous:bool}
pub fn reconcile(w:[Observation;3])->Report{
 let mut r=Report{unavailable:0,invalid:0,matched:0,conflict:false,unanimous:false};
 let mut first=None;
 for (i,x) in w.iter().enumerate(){let bit=1u8<<i;match x{
 Observation::Unavailable=>r.unavailable|=bit,
 Observation::Invalid=>r.invalid|=bit,
 Observation::Match(d)=>{r.matched|=bit;if let Some(p)=first{if p!=*d{r.conflict=true}}else{first=Some(*d)}}
 }}
 r.unanimous=r.matched==7&&!r.conflict;r
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn exhaustive(){let v=[Observation::Unavailable,Observation::Invalid,Observation::Match([0;32]),Observation::Match([1;32]),Observation::Match([2;32])];let mut cases=0;
 for i in 0..5{for j in 0..5{for k in 0..5{
 let ids=[i,j,k];let r=reconcile([v[i],v[j],v[k]]);
 let expected=|kind:usize|ids.iter().enumerate().filter(|(_,x)|if kind==2{**x>=2}else{**x==kind}).fold(0u8,|m,(n,_)|m|(1<<n));
 assert_eq!(r.unavailable,expected(0));assert_eq!(r.invalid,expected(1));assert_eq!(r.matched,expected(2));
 let c=(i>=2&&j>=2&&i!=j)||(i>=2&&k>=2&&i!=k)||(j>=2&&k>=2&&j!=k);
 assert_eq!(r.conflict,c);assert_eq!(r.unanimous,i>=2&&i==j&&j==k);assert_eq!(r.unavailable|r.invalid|r.matched,7);cases+=1;
 }}}
 println!("EC005_CASES={cases} ASSERTIONS={}",cases*6);
 }
}
