//! PS-001: persistent epoch claims, native qualification only. .dlw
//! Requires a pre-provisioned, trusted directory; rollback/deletion is not protected.
use std::{fs::{self,OpenOptions},io::{self,Write},path::Path};
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Identity{pub epoch:u64,pub allocation:u64,pub worker:u8,pub generation:u64}
pub struct Session{epoch:u64,next:u64,generations:[u64;3]}
fn invalid(msg:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,msg)}
impl Session{
 /// Linux qualification: atomic create_new arbitrates concurrent claims.
 /// Failed or partially written claims are never recycled.
 pub fn claim(root:&Path)->io::Result<Self>{
  let mut high=0u64;
  for entry in fs::read_dir(root)?{let entry=entry?;let name=entry.file_name();let name=name.to_str().ok_or_else(||invalid("non-UTF8 entry"))?;
   let n=name.strip_prefix("epoch-").ok_or_else(||invalid("foreign entry"))?;
   let epoch=n.parse::<u64>().map_err(|_|invalid("invalid epoch"))?;
   if epoch==0||format!("{epoch:020}")!=n||!entry.file_type()?.is_file(){return Err(invalid("invalid claim"))} high=high.max(epoch);
  }
  loop{high=high.checked_add(1).ok_or_else(||invalid("epoch exhausted"))?;
   let path=root.join(format!("epoch-{high:020}"));
   match OpenOptions::new().write(true).create_new(true).open(path){
    Ok(mut f)=>{writeln!(f,"PS-001 epoch {high}")?;f.sync_all()?;fs::File::open(root)?.sync_all()?;return Ok(Self{epoch:high,next:0,generations:[0;3]})},
    Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
    Err(e)=>return Err(e)
   }
  }
 }
 pub fn epoch(&self)->u64{self.epoch}
 pub fn allocate(&mut self,worker:u8)->Option<Identity>{let generation=self.generations.get(worker as usize)?.checked_add(1)?;let allocation=self.next.checked_add(1)?;self.next=allocation;self.generations[worker as usize]=generation;Some(Identity{epoch:self.epoch,allocation,worker,generation})}
}
