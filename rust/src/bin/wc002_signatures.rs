//! WC-002 pinned Ed25519 authentication of canonical witness envelope. .dlw
#[path="../portable_sha256.rs"]mod sha;
use std::{fs,io::{self,Read},path::Path,process::{Command,Stdio}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"witness envelope denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn label(s:&str)->bool{!s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(s:&str)->String{sha::sha256(format!("PHOTON16-WC001-ENVELOPE\0{s}").as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>2048{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(2049).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn bytes(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=16||!a[2..5].iter().all(|s|digest(s))||!digest(&a[6]){return Err(bad())}
 let s=read(Path::new(&a[1]))?;if hash(&s)!=a[6]{return Err(bad())}
 let p:Vec<_>=s.split('\n').collect();if p.len()!=9||p[0]!="WC001-WITNESSES-V1"||p[1]!=a[2]||p[2]!=a[3]||p[3]!=a[4]||p[4]!=a[5]||!p[8].is_empty(){return Err(bad())}
 let n=num(p[4])?;if n==0||p[1]==p[2]||p[1]=="0".repeat(64)||p[3]=="0".repeat(64){return Err(bad())}
 let mut labels=Vec::new();let mut keys=Vec::new();
 for (i,line) in p[5..8].iter().enumerate(){let w:Vec<_>=line.split(' ').collect();if w.len()!=4||w[0]!=format!("W{}",i+1)||!label(w[1])||!digest(w[2])||w[2]=="0".repeat(64)||!digest(w[3])||w[3]=="0".repeat(64)||labels.contains(&w[1])||keys.contains(&w[2]){return Err(bad())}labels.push(w[1]);keys.push(w[2]);}
 // Verify exact canonical DER SPKI bytes (Ed25519 OID, 32-byte public key).
 // The nine additional arguments are (key file, signature file, externally supplied key pin) triples.
 // Private scratch directory, create-only files, exact bytes passed to OpenSSL; no shell.
 use std::os::unix::fs::DirBuilderExt;
 let dir=std::env::temp_dir().join(format!("photon16-wc002-{}",std::process::id()));
 fs::DirBuilder::new().mode(0o700).create(&dir)?;
 let result=(||->io::Result<()>{
 for i in 0..3 {
 let key=bytes(Path::new(&a[7+i*3]),44)?;let sig=bytes(Path::new(&a[8+i*3]),64)?;let fixed=&a[9+i*3];
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||!digest(fixed)||hex(&sha::sha256(&key))!=*fixed||keys[i]!=fixed{return Err(bad())}
 let msg=format!("PHOTON16-WC002-SIGNATURE-V1\nW{}\n{}\n",i+1,a[6]);
 let kp=dir.join("key");let sp=dir.join("signature");let mp=dir.join("message");
 for (p,b) in [(&kp,key.as_slice()),(&sp,sig.as_slice()),(&mp,msg.as_bytes())]{use std::io::Write;let mut file=fs::OpenOptions::new().create_new(true).write(true).open(p)?;file.write_all(b)?;}
 let status=Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(&kp).args(["-rawin","-in"]).arg(&mp).arg("-sigfile").arg(&sp).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
 if !status.success(){return Err(bad())}
 for p in [&kp,&sp,&mp]{fs::remove_file(p)?;}
 }Ok(())})();
 let cleanup=fs::remove_dir_all(&dir);result?;cleanup?;
 println!("WITNESS_SIGNATURES_MATCH {n} {} AUTHENTICATED_KEYS 3 CUSTODY_UNVERIFIED AUTHORITY_HOLD",a[6]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
