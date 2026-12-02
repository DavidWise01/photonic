//! DF-001 bounded quorum geometry; no cryptographic or custody authority. .dlw
fn quorum(mask:u8)->bool{mask<8&&mask.count_ones()>=2}
fn classify(a:u8,b:u8)->&'static str{
 if a>=8||b>=8{return "INVALID_MASK"}
 if quorum(a)&&quorum(b){"COMPETING_QUORUMS_HOLD"}
 else if quorum(a)||quorum(b){"SINGLE_QUORUM_CANDIDATE"}
 else{"INSUFFICIENT_QUORUM"}
}
fn main(){let a:Vec<_>=std::env::args().collect();if a.len()!=3{eprintln!("usage: df001_quorum <branch-a-mask> <branch-b-mask>");std::process::exit(2)}
 let parse=|s:&str|s.parse::<u8>().ok().filter(|n|*n<8);
 match(parse(&a[1]),parse(&a[2])){(Some(x),Some(y))=>println!("{} OVERLAP {} AUTHORITY_HOLD",classify(x,y),(x&y).count_ones()),_=>{eprintln!("INVALID_MASK");std::process::exit(2)}}
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn exhaustive_pairs(){let mut counts=[0;3];for a in 0..8{for b in 0..8{match classify(a,b){"COMPETING_QUORUMS_HOLD"=>counts[0]+=1,"SINGLE_QUORUM_CANDIDATE"=>counts[1]+=1,_=>counts[2]+=1}}}assert_eq!(counts,[16,32,16]);}
 #[test]fn one_equivocator(){assert_eq!(classify(3,6),"COMPETING_QUORUMS_HOLD");assert_eq!((3u8&6).count_ones(),1);}
 #[test]fn restoration_geometry(){let mut counts=[0;4];for _ in 0..8{for m in 0u16..512{counts[((m>>6)&7).count_ones() as usize]+=1;}}assert_eq!(counts,[512,1536,1536,512]);}
}
