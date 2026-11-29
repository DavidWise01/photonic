//! CC-005 experimental pinned witness roster; independence not established. .dlw
use std::{fs,io,path::{Path,PathBuf},process::Command,collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid witness evidence")}
pub const ROLES:[&str;3]=["archive","runtime","custody"];
pub struct Witness{pub id:String,pub role:String,pub key:PathBuf,pub envelope:PathBuf}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
pub fn payload(id:&str,role:&str,archive:&str,epoch:u64,count:u64,head:&str)->io::Result<Vec<u8>>{
 if !token(id)||!ROLES.contains(&role)||!token(archive)||epoch==0||count==0||head.len()!=64||!head.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}
 Ok(format!("PHOTON16-CC005-V1\nid={id}\nrole={role}\narchive={archive}\nepoch={epoch}\nrecords={count}\nhead={head}\n").into_bytes())
}
pub fn adjudicate(roster:&[Witness;3],archive:&str,epoch:u64,count:u64,head:&str)->io::Result<()>{
 let mut ids=BTreeSet::new();let mut keys=BTreeSet::new();
 for (w,role) in roster.iter().zip(ROLES){
  if w.role!=role||!ids.insert(w.id.clone()){return Err(bad())}
  let o=Command::new("openssl").args(["pkey","-pubin","-in"]).arg(&w.key).args(["-outform","DER"]).output()?;
  // Canonical Ed25519 SPKI prefix, followed by the 32-byte public key.
  if !o.status.success()||o.stdout.len()!=44||o.stdout[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||!keys.insert(o.stdout){return Err(bad())}
  let expected=payload(&w.id,&w.role,archive,epoch,count,head)?;
  crate::signed_resource_checkpoint::verify(&w.envelope,&w.key,&expected)?;
 }
 Ok(())
}
