//! PS-005 experimental transaction fence. Exclusive caller, trusted filesystem. .dlw
use std::{fs,io::{self,Read,Write},path::Path};
use crate::{persistent_identity::Session,session_reset_fence};
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn write(root:&Path,name:&str,body:&str)->io::Result<()>{
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(root.join(name))?;
 f.write_all(body.as_bytes())?;f.sync_all()?;fs::File::open(root)?.sync_all()
}
fn exact(root:&Path,name:&str,body:&str)->io::Result<()>{
 let mut s=String::new();fs::File::open(root.join(name))?.take(128).read_to_string(&mut s)?;
 if s!=body{return Err(bad("invalid transaction evidence"))}Ok(())
}
/// All prior transactions must have explicit publication and closure.
fn audit(root:&Path)->io::Result<u64>{
 let mut count=0u64;for entry in fs::read_dir(root)?{let e=entry?;if !e.file_type()?.is_file(){return Err(bad("foreign entry"))}count=count.checked_add(1).ok_or_else(||bad("overflow"))?;}
 if count%3!=0{return Err(bad("incomplete transaction"))}
 let mut epoch=0u64;
 for n in 1..=count/3{let id=format!("{n:020}");
 exact(root,&format!("intent-{id}"),&format!("INTENT {n}\n"))?;
 let mut s=String::new();fs::File::open(root.join(format!("publish-{id}")))?.take(128).read_to_string(&mut s)?;
 let v=s.strip_prefix("PUBLISH ").and_then(|x|x.strip_suffix('\n')).and_then(|x|x.parse::<u64>().ok()).ok_or_else(||bad("publication"))?;
 if v<=epoch||s!=format!("PUBLISH {v}\n"){return Err(bad("epoch order"))}
 exact(root,&format!("close-{id}"),&format!("CLOSE {v}\n"))?;epoch=v;
 }Ok(count/3)
}
pub struct Transaction{pub session:Session,id:u64}
impl Transaction{
 pub fn begin(root:&Path,interrupt:u8)->io::Result<Self>{
 let dir=root.join("transactions");let id=audit(&dir)?.checked_add(1).ok_or_else(||bad("overflow"))?;
 write(&dir,&format!("intent-{id:020}"),&format!("INTENT {id}\n"))?;
 if interrupt==1{std::process::exit(71)}
 let session=session_reset_fence::claim(root)?;
 if interrupt==2{std::process::exit(72)}
 write(&dir,&format!("publish-{id:020}"),&format!("PUBLISH {}\n",session.epoch()))?;
 if interrupt==3{std::process::exit(73)}
 Ok(Self{session,id})
 }
 /// Experimental clean closure requires zero logical reservations.
 pub fn close(self,root:&Path)->io::Result<()>{
 let h=crate::bounded_resource_history::History::replay(&root.join("records"))?;
 if h.active()!=0||h.reserved!=0||!h.conserved(){return Err(bad("unresolved reservations"))}
 write(&root.join("transactions"),&format!("close-{:020}",self.id),&format!("CLOSE {}\n",self.session.epoch()))
 }
}
