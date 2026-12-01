//! EC-002 pinned issuer signature over exact receipt bytes. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read,Write},path::{Path,PathBuf},process::Command};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"issuer denied")}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64>cap{return Err(bad())}Ok(b)}
struct Scratch(PathBuf);
impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn save(d:&Path,name:&str,b:&[u8])->io::Result<PathBuf>{let p=d.join(name);let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&p)?;f.write_all(b)?;Ok(p)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=6||!digest(&a[4])||!digest(&a[5]){return Err(bad())}
 let receipt=read(Path::new(&a[1]),1024)?;let key=read(Path::new(&a[2]),44)?;let sig=read(Path::new(&a[3]),64)?;
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||hash(&key)!=a[4]{return Err(bad())}
 let mut committed=b"PHOTON16-EC001-RECEIPT\0".to_vec();committed.extend_from_slice(&receipt);if hash(&committed)!=a[5]{return Err(bad())}
 let mut msg=b"PHOTON16-EC002-ISSUER\0".to_vec();msg.extend_from_slice(&receipt);
 // Snapshot validated bytes in a private create-only directory. Cooperating filesystem only.
 #[cfg(unix)]use std::os::unix::fs::DirBuilderExt;
 let mut root=std::env::temp_dir();root.push(format!("photon16-ec002-{}",std::process::id()));
 let mut builder=fs::DirBuilder::new();#[cfg(unix)]builder.mode(0o700);builder.create(&root)?;let scratch=Scratch(root);
 let k=save(&scratch.0,"key.der",&key)?;let s=save(&scratch.0,"signature",&sig)?;let m=save(&scratch.0,"message",&msg)?;
 let result=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(k).arg("-rawin").arg("-in").arg(m).arg("-sigfile").arg(s).output()?;
 if !result.status.success(){return Err(bad())}
 println!("ISSUER_MATCH {} {} RECEIPT_SEMANTICS_UNVERIFIED FRESHNESS_UNVERIFIED CUSTODY_INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD",a[4],a[5]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
