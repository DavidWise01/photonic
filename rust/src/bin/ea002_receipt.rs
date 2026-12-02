//! EA-002 signed acquisition receipt; no remote transport. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"external anchor denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-EA001-ANCHOR\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>1024{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(1025).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn bytes(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn hex(b:&[u8])->String{sha::sha256(b).iter().map(|v|format!("{v:02x}")).collect()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=14||!a[4..8].iter().all(|s|digest(s))||!digest(&a[9])||!digest(&a[11])||!digest(&a[13]){return Err(bad())}
 let d=&a[2];if d.is_empty()||d.len()>32||!d.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'){return Err(bad())}
 let n:u64=a[3].parse().map_err(|_|bad())?;if n.to_string()!=a[3]||n==0{return Err(bad())}
 let zero="0".repeat(64);if a[4]==zero||a[5]==zero||(n==1)!=(a[6]==zero){return Err(bad())}
 let s=read(Path::new(&a[1]))?;
 let expected=format!("EA001-ANCHOR-V1\n{d}\n{n}\n{}\n{}\n{}\n",a[4],a[5],a[6]);
 if s!=expected||hash(&s)!=a[7]{return Err(bad())}
 let receipt=read(Path::new(&a[8]))?;
 let expected_receipt=format!("EA002-ACQUISITION-V1\n{d}\n{n}\n{}\n{}\n{}\n{}\n",a[7],hex(s.as_bytes()),a[9],a[11]);
 let rp=hex(format!("PHOTON16-EA002-RECEIPT\0{receipt}").as_bytes());
 if receipt!=expected_receipt||rp!=a[13]||a[9]==zero{return Err(bad())}
 let key=bytes(Path::new(&a[10]),44)?;let sig=bytes(Path::new(&a[12]),64)?;
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||hex(&key)!=a[11]{return Err(bad())}
 use std::os::unix::fs::DirBuilderExt;
 let scratch=std::env::temp_dir().join(format!("photon16-ea002-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&scratch)?;
 let result=(||->io::Result<()>{
 let kp=scratch.join("key");let sp=scratch.join("signature");let mp=scratch.join("message");
 let msg=format!("PHOTON16-EA002-SIGNATURE-V1\n{rp}\n");
 for (p,b) in [(&kp,key.as_slice()),(&sp,sig.as_slice()),(&mp,msg.as_bytes())]{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(b)?;}
 let status=Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(&kp).args(["-rawin","-in"]).arg(&mp).arg("-sigfile").arg(&sp).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
 if !status.success(){return Err(bad())}Ok(())})();
 let cleanup=fs::remove_dir_all(&scratch);result?;cleanup?;
 println!("ACQUISITION_RECEIPT_MATCH {n} {rp} ANCHOR {} KEY {} TRANSPORT_UNVERIFIED FRESHNESS_UNVERIFIED CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[7],a[11]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
