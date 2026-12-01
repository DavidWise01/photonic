//! WC-001 canonical three-witness declaration envelope; not signature authentication. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"witness envelope denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn label(s:&str)->bool{!s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-WC001-ENVELOPE\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>2048{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(2049).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=7||!a[2..5].iter().all(|s|digest(s))||!digest(&a[6]){return Err(bad())}
 let s=read(Path::new(&a[1]))?;if hash(&s)!=a[6]{return Err(bad())}
 let p:Vec<_>=s.split('\n').collect();if p.len()!=9||p[0]!="WC001-WITNESSES-V1"||p[1]!=a[2]||p[2]!=a[3]||p[3]!=a[4]||p[4]!=a[5]||!p[8].is_empty(){return Err(bad())}
 let n=num(p[4])?;if n==0||p[1]==p[2]||p[1]=="0".repeat(64)||p[3]=="0".repeat(64){return Err(bad())}
 let mut labels=Vec::new();let mut keys=Vec::new();
 for (i,line) in p[5..8].iter().enumerate(){let w:Vec<_>=line.split(' ').collect();if w.len()!=4||w[0]!=format!("W{}",i+1)||!label(w[1])||!digest(w[2])||w[2]=="0".repeat(64)||!digest(w[3])||w[3]=="0".repeat(64)||labels.contains(&w[1])||keys.contains(&w[2]){return Err(bad())}labels.push(w[1]);keys.push(w[2]);}
 println!("WITNESS_ENVELOPE_MATCH {n} {} DECLARATIONS 3 SIGNATURES_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[6]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
