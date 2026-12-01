//! AT-004 pinned three-role Ed25519 roster, OpenSSL verifier. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path,process::Command,collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"witness denied")}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64>cap{return Err(bad())}Ok(b)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=5||!digest(&a[2])||!digest(&a[3]){return Err(bad())}
 let dir=Path::new(&a[1]);let roster=read(&dir.join("roster"),512)?;if hash(&roster)!=a[2]{return Err(bad())}
 let message=read(Path::new(&a[4]),256)?;if message!=format!("PHOTON16-AT004-V1\n{}\n{}\n",a[2],a[3]).as_bytes(){return Err(bad())}
 let mut canonical=String::new();let mut seen=BTreeSet::new();
 for role in ["archive","runtime","custody"]{
 let key=dir.join(format!("{role}.der"));let b=read(&key,44)?;
 // Canonical Ed25519 SubjectPublicKeyInfo: fixed ASN.1 prefix and 32-byte key.
 if b.len()!=44||b[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||!seen.insert(hash(&b)){return Err(bad())}
 canonical+=&format!("{role} {}\n",hash(&b));
 }
 if canonical.as_bytes()!=roster{return Err(bad())}
 for role in ["archive","runtime","custody"]{
 let key=dir.join(format!("{role}.der"));let sig=dir.join(format!("{role}.sig"));if read(&sig,64)?.len()!=64{return Err(bad())}
 let result=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(key).arg("-rawin").arg("-in").arg(&a[4]).arg("-sigfile").arg(sig).output()?;
 if !result.status.success(){return Err(bad())}
 }
 println!("WITNESS_MATCH {} {} DISTINCT_KEYS 3 CUSTODY_INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD",a[2],a[3]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
