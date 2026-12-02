//! IF-001 canonical finality candidate; no signing, mutation or admission. .dlw
#[path="../derived_transaction_inventory.rs"] mod inventory;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"finality candidate denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn candidate(ack:&str,high:&str,freeze:&str,prev:&str)->io::Result<String>{
 let a:Vec<_>=ack.split('\n').collect();
 if a.len()!=5||a[0]!="PB004-ACK-V1"||!digest(a[2])||!digest(a[3])||!a[4].is_empty()||!digest(prev){return Err(bad())}
 let n:u64=a[1].parse().map_err(|_|bad())?;
 if n==0||n>1024||a[1]!=n.to_string()||(n==1)!=(prev=="0".repeat(64)){return Err(bad())}
 if high!=format!("PB004-HIGHWATER-V1\n{n}\n{}\n{}\n",a[2],a[3])||freeze.is_empty(){return Err(bad())}
 let ap=inventory::hash("PHOTON16-IF001-ACK",ack);
 let hp=inventory::hash("PHOTON16-IF001-HIGHWATER",high);
 let fp=inventory::hash("PHOTON16-IF001-FREEZE",freeze);
 Ok(format!("IF001-FINALITY-V1\n{n}\n{}\n{}\n{ap}\n{hp}\n{fp}\n{prev}\n",a[2],a[3]))
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=5{return Err(bad())}
 let c=candidate(&read(Path::new(&a[1]),4096)?,&read(Path::new(&a[2]),4096)?,&read(Path::new(&a[3]),65536)?,&a[4])?;
 print!("{c}");println!("CANDIDATE_SHA256 {} AUTHORITY_HOLD",inventory::hash("PHOTON16-IF001-FINALITY",&c));Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn binding(){let p="a".repeat(64);let c="b".repeat(64);let z="0".repeat(64);let a=format!("PB004-ACK-V1\n1\n{p}\n{c}\n");let h=format!("PB004-HIGHWATER-V1\n1\n{p}\n{c}\n");let x=candidate(&a,&h,"freeze",&z).unwrap();assert_ne!(x,candidate(&a,&h,"changed",&z).unwrap());assert!(candidate(&a,&h,"freeze",&p).is_err());assert!(candidate(&a,&h.replace(&p,&c),"freeze",&z).is_err());}
}
