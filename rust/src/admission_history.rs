//! CC-006 derivative of frozen PS-003; clean-boundary checkpoint replay. .dlw
//! Trusted single-writer directory; no cryptographic or rollback protection.
use std::{fs,io::{self,Read},path::Path};
use crate::persistent_identity::Identity;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]struct Active{key:Identity,bytes:u64,stage:u8}
#[derive(Clone,Debug,Default,PartialEq,Eq)]pub struct History{pub records:u64,pub epoch:u64,pub allocation:u64,generations:[u64;3],slots:[Option<Active>;3],pub admitted:u128,pub returned:u128,pub allocated:u128,pub released:u128,pub reserved:u64}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid bounded archive")}
impl History{
 pub fn active(&self)->usize{self.slots.iter().flatten().count()}
 pub fn conserved(&self)->bool{self.admitted==self.returned+self.active() as u128&&self.allocated==self.released+self.reserved as u128&&self.reserved==self.slots.iter().flatten().map(|a|a.bytes).sum::<u64>()&&self.reserved<=17408}
 pub fn apply(&mut self,line:&str)->io::Result<()>{
 let p:Vec<_>=line.split_whitespace().collect();let seq=self.records.checked_add(1).ok_or_else(bad)?;if p.len()!=7||p[0].parse::<u64>().ok()!=Some(seq){return Err(bad())}
 let key=Identity{epoch:p[2].parse().map_err(|_|bad())?,allocation:p[3].parse().map_err(|_|bad())?,worker:p[4].parse().map_err(|_|bad())?,generation:p[5].parse().map_err(|_|bad())?};let b:u64=p[6].parse().map_err(|_|bad())?;if key.worker>=3||key.epoch==0||key.allocation==0||key.generation==0||format!("{seq} {} {} {} {} {} {b}\n",p[1],key.epoch,key.allocation,key.worker,key.generation)!=line{return Err(bad())}let i=key.worker as usize;
 match p[1]{
 "A"=>{if key.epoch<self.epoch||self.slots[i].is_some()||![256,3840,13312].contains(&b)||self.reserved+b>17408{return Err(bad())}
 if key.epoch>self.epoch{if self.active()!=0{return Err(bad())}self.epoch=key.epoch;self.allocation=0;self.generations=[0;3];}
 if key.allocation<=self.allocation||key.generation<=self.generations[i]{return Err(bad())}self.allocation=key.allocation;self.generations[i]=key.generation;self.slots[i]=Some(Active{key,bytes:b,stage:0});self.reserved+=b;self.admitted+=1;self.allocated+=b as u128;},
 "C"|"O"|"R"=>{let a=self.slots[i].as_mut().ok_or_else(bad)?;let expected=match p[1]{"C"=>0,"O"=>1,_=>2};if b!=0||a.key!=key||a.stage!=expected{return Err(bad())}if expected==2{self.reserved-=a.bytes;self.released+=a.bytes as u128;self.returned+=1;self.slots[i]=None;}else{a.stage+=1;}},
 _=>return Err(bad())}self.records=seq;if !self.conserved(){return Err(bad())}Ok(())
 }
 /// Fixed-size record buffer, fixed three active slots, no historical ID set.
 /// Enumeration validates count and canonical names without sorting or retaining them.
 pub fn replay(root:&Path)->io::Result<Self>{let mut count=0u64;for e in fs::read_dir(root)?{let e=e?;let n=e.file_name().into_string().map_err(|_|bad())?;let id=n.strip_prefix("record-").ok_or_else(bad)?.parse::<u64>().map_err(|_|bad())?;if id==0||n!=format!("record-{id:020}")||!e.file_type()?.is_file(){return Err(bad())}count=count.checked_add(1).ok_or_else(bad)?;}
 let mut h=Self::default();for i in 1..=count{let mut s=String::new();fs::File::open(root.join(format!("record-{i:020}")))?.take(257).read_to_string(&mut s)?;if s.len()>256{return Err(bad())}h.apply(&s)?;}Ok(h)}
}

impl History{
 pub fn checkpoint(&self)->io::Result<String>{
 if self.active()!=0||!self.conserved()||self.records==0{return Err(bad())}
 Ok(format!("{} {} {} {} {} {} {} {} {} {}\n",self.records,self.epoch,self.allocation,self.generations[0],self.generations[1],self.generations[2],self.admitted,self.returned,self.allocated,self.released))
 }
 pub fn restore(s:&str)->io::Result<Self>{
 let p:Vec<_>=s.split_whitespace().collect();if p.len()!=10{return Err(bad())}
 let mut h=Self::default();
 h.records=p[0].parse().map_err(|_|bad())?;h.epoch=p[1].parse().map_err(|_|bad())?;h.allocation=p[2].parse().map_err(|_|bad())?;
 for i in 0..3{h.generations[i]=p[3+i].parse().map_err(|_|bad())?;}
 h.admitted=p[6].parse().map_err(|_|bad())?;h.returned=p[7].parse().map_err(|_|bad())?;h.allocated=p[8].parse().map_err(|_|bad())?;h.released=p[9].parse().map_err(|_|bad())?;
 if h.epoch==0||h.allocation==0||h.admitted==0||h.admitted.checked_mul(4)!=Some(h.records as u128)||h.checkpoint()?!=s{return Err(bad())}Ok(h)
 }
}

impl History {
 pub fn propose(&self,worker:u8,bytes:u64)->io::Result<Identity>{
 if worker>=3||self.slots[worker as usize].is_some()||![256,3840,13312].contains(&bytes)||self.reserved.checked_add(bytes).ok_or_else(bad)?>17408{return Err(bad())}
 Ok(Identity{epoch:self.epoch.max(1),allocation:self.allocation.checked_add(1).ok_or_else(bad)?,worker,generation:self.generations[worker as usize].checked_add(1).ok_or_else(bad)?})
 }
}
