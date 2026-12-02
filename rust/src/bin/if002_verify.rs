//! IF-002 pinned Ed25519 finality authentication; no admission. .dlw
#[path="../portable_sha256.rs"] mod sha;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"finality denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn read(p:&str,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn validate(c:&str,key:&[u8],sig:&[u8],pin:&str,w:&[String])->io::Result<()>{
 let p:Vec<_>=c.split('\n').collect();
 if p.len()!=9||p[0]!="IF001-FINALITY-V1"||!p[2..8].iter().all(|x|digest(x))||!p[8].is_empty(){return Err(bad())}
 let n:u64=p[1].parse().map_err(|_|bad())?;
 if n==0||n>1024||p[1]!=n.to_string()||(n==1)!=(p[7]=="0".repeat(64)){return Err(bad())}
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||!digest(pin)||hex(&sha::sha256(key))!=pin||w.len()!=3||w.iter().any(|v|!digest(v)||v==pin)||w[0]==w[1]||w[0]==w[2]||w[1]==w[2]{return Err(bad())}Ok(())
}
fn verify(c:&[u8],key:&[u8],sig:&[u8])->io::Result<()>{
 use std::os::unix::fs::DirBuilderExt;
 let d=std::env::temp_dir().join(format!("photon16-if002-{}",std::process::id()));
 fs::DirBuilder::new().mode(0o700).create(&d)?;
 let result=(||{let k=d.join("key");let s=d.join("sig");let m=d.join("msg");
 let mut msg=b"PHOTON16-IF002-SIGNATURE-V1\n".to_vec();msg.extend_from_slice(c);
 for (p,b) in [(&k,key),(&s,sig),(&m,msg.as_slice())]{fs::OpenOptions::new().write(true).create_new(true).open(p)?.write_all(b)?;}
 let ok=Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(k).args(["-rawin","-in"]).arg(m).arg("-sigfile").arg(s).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success();
 if !ok{return Err(bad())}Ok(())})();
 let cleanup=fs::remove_dir_all(&d);result?;cleanup
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=8{return Err(bad())}
 let c=read(&a[1],4096)?;let k=read(&a[2],44)?;let s=read(&a[3],64)?;
 validate(std::str::from_utf8(&c).map_err(|_|bad())?,&k,&s,&a[4],&a[5..8])?;
 verify(&c,&k,&s)?;
 println!("FINALITY_SIGNATURE_VALID CALLER_PINS_ASSUMED ANCESTRY_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
