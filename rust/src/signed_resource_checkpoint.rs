//! CC-003 experimental Ed25519 checkpoint envelope. OpenSSL 3 required. .dlw
use std::{fs,io::{self,Write},path::Path,process::Command};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid checkpoint")}
pub fn payload(archive:&str,epoch:u64,count:u64,head:&str)->io::Result<Vec<u8>>{
 if archive.is_empty()||archive.len()>128||!archive.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')||epoch==0||count==0||head.len()!=64||!head.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}
 Ok(format!("PHOTON16-CC003-V1\narchive={archive}\nepoch={epoch}\nrecords={count}\nhead={head}\n").into_bytes())
}
fn put(path:&Path,bytes:&[u8])->io::Result<()>{let mut f=fs::OpenOptions::new().write(true).create_new(true).open(path)?;f.write_all(bytes)?;f.sync_all()}
pub fn verify(root:&Path,public:&Path,expected:&[u8])->io::Result<()>{
 let p=root.join("checkpoint");let s=root.join("signature");
 if fs::metadata(&p)?.len()!=expected.len() as u64||fs::read(&p)?!=expected||fs::metadata(&s)?.len()!=64{return Err(bad())}
 let status=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(public).args(["-rawin","-in"]).arg(p).arg("-sigfile").arg(s).output()?;
 if !status.status.success(){return Err(bad())}Ok(())
}
pub fn sign(root:&Path,private:&Path,public:&Path,expected:&[u8])->io::Result<()>{
 let p=root.join("checkpoint");let s=root.join("signature");put(&p,expected)?;
 // OpenSSL output is captured before exclusive creation; incomplete pairs fail closed.
 let o=Command::new("openssl").args(["pkeyutl","-sign","-inkey"]).arg(private).args(["-rawin","-in"]).arg(&p).output()?;
 if !o.status.success()||o.stdout.len()!=64{return Err(bad())}put(&s,&o.stdout)?;fs::File::open(root)?.sync_all()?;verify(root,public,expected)
}
