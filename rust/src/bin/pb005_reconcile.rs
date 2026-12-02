//! PB-005: observational publication recovery classifier; no mutation or admission. .dlw
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Recovery { Empty, Reserved, ConsumedUnpublished, PublishedUnacknowledged, AcknowledgedUnanchored, Anchored, Inconsistent }
fn classify(bits:u8)->Recovery {
    match bits {0=>Recovery::Empty,1=>Recovery::Reserved,3=>Recovery::ConsumedUnpublished,7=>Recovery::PublishedUnacknowledged,15=>Recovery::AcknowledgedUnanchored,31=>Recovery::Anchored,_=>Recovery::Inconsistent}
}
fn main(){
    let args:Vec<_>=std::env::args().collect();
    if args.len()!=2 { eprintln!("usage: pb005_reconcile <validated evidence mask 0..31>");std::process::exit(2); }
    let mask=match args[1].parse::<u8>() { Ok(n) if n<=31=>n,_=>{eprintln!("invalid mask");std::process::exit(2)} };
    println!("{:?} AUTHORITY_HOLD REISSUE_DENIED",classify(mask));
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn exhaustive(){let valid=[0,1,3,7,15,31];for n in 0..32 {assert_eq!(classify(n)!=Recovery::Inconsistent,valid.contains(&n));}}
    #[test]fn interrupted(){assert_eq!(classify(3),Recovery::ConsumedUnpublished);assert_eq!(classify(7),Recovery::PublishedUnacknowledged);assert_eq!(classify(15),Recovery::AcknowledgedUnanchored);}
}
