//! ST-005 advisory bounded logical retention; no physical allocator authority. .dlw
pub const MAX_BYTES:u64=1_048_576;
pub const MAX_RECORDS:u64=1024;
#[derive(Debug,PartialEq,Eq)]
pub enum Decision{Admit,Hold}
pub fn admit(retained:u64,staged:u64,records:u64,intent:u64)->(Decision,u64){
 // Preparation is already present in staged bytes. Commit adds evidence copy,
 // challenge marker (ST003-USED-V1 + max u64 + digest + newlines), and successor.
 if intent==0||intent>1280||staged<intent||records>=MAX_RECORDS{return (Decision::Hold,0)}
 let Some(total)=retained.checked_add(staged).and_then(|v|v.checked_add(intent)).and_then(|v|v.checked_add(100)).and_then(|v|v.checked_add(101))else{return (Decision::Hold,0)};
 if total>MAX_BYTES{(Decision::Hold,0)}else{(Decision::Admit,total)}
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn matrix(){let mut cases=0;for r in [0,1,100,1047000,1048575,1048576,u64::MAX]{for s in [0,1,1280,2560,u64::MAX]{for n in [0,1,1023,1024,u64::MAX]{for i in [0,1,1280,1281,u64::MAX]{
 let t=r as u128+s as u128+i as u128+201;let ok=i>0&&i<=1280&&s>=i&&n<1024&&t<=1048576;let (d,b)=admit(r,s,n,i);assert_eq!(d==Decision::Admit,ok);assert_eq!(b,if ok{t as u64}else{0});cases+=1;
 }}}}println!("ST005_CASES={cases} ASSERTIONS={}",cases*2);}
 #[test]fn exact(){assert_eq!(admit(MAX_BYTES-203,1,1023,1),(Decision::Admit,MAX_BYTES));assert_eq!(admit(MAX_BYTES-202,1,1023,1),(Decision::Hold,0));}
}
