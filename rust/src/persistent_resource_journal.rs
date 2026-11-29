//! PS-002 experimental single-writer resource journal. .dlw
//! Trusted directory, no rollback or authenticated witness guarantee.
use std::{collections::BTreeMap,fs::{self,OpenOptions},io::{self,Write},path::{Path,PathBuf}};
use crate::persistent_identity::Identity;
const LIMIT: u64=17408;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Event{Admit(Identity,u64),Cancel(Identity),SimulatedObservation(Identity),SimulatedReturn(Identity)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Stage{Running,Stopping,Observed,Returned}
#[derive(Clone,Debug,Default,PartialEq,Eq)]
pub struct State{rows:BTreeMap<Identity,(u64,Stage)>,pub reserved:u64,pub admitted:u128,pub returned:u128,pub allocated:u128,pub released:u128}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid journal transition or record")}
impl State{
 pub fn apply(&mut self,event:Event)->io::Result<()>{
 match event{
 Event::Admit(k,b)=>{if k.epoch==0||k.allocation==0||k.generation==0||k.worker>=3||![256,3840,13312].contains(&b)||self.rows.contains_key(&k)||self.rows.iter().any(|(id,(_,s))|id.worker==k.worker&&*s!=Stage::Returned)||self.reserved+b>LIMIT{return Err(bad())}
 if self.rows.keys().any(|id|id.epoch==k.epoch&&(id.allocation==k.allocation||(id.worker==k.worker&&id.generation>=k.generation))){return Err(bad())}
 self.rows.insert(k,(b,Stage::Running));self.reserved+=b;self.admitted+=1;self.allocated+=b as u128;},
 Event::Cancel(k)=>{let (_,s)=self.rows.get_mut(&k).ok_or_else(bad)?;if *s!=Stage::Running{return Err(bad())}*s=Stage::Stopping;},
 Event::SimulatedObservation(k)=>{let (_,s)=self.rows.get_mut(&k).ok_or_else(bad)?;if *s!=Stage::Stopping{return Err(bad())}*s=Stage::Observed;},
 Event::SimulatedReturn(k)=>{let (b,s)=self.rows.get_mut(&k).ok_or_else(bad)?;if *s!=Stage::Observed{return Err(bad())}*s=Stage::Returned;self.reserved-=*b;self.returned+=1;self.released+=*b as u128;}
 } Ok(())
 }
 pub fn conserved(&self)->bool{let active=self.rows.values().filter(|(_,s)|*s!=Stage::Returned).count();self.admitted==self.returned+active as u128&&self.allocated==self.released+self.reserved as u128&&self.reserved==self.rows.values().filter(|(_,s)|*s!=Stage::Returned).map(|(b,_)|*b).sum::<u64>()&&active<=3&&self.reserved<=LIMIT}
}
fn encode(seq:u64,e:Event)->String{let (kind,k,b)=match e{Event::Admit(k,b)=>("A",k,b),Event::Cancel(k)=>("C",k,0),Event::SimulatedObservation(k)=>("O",k,0),Event::SimulatedReturn(k)=>("R",k,0)};format!("{seq} {kind} {} {} {} {} {b}\n",k.epoch,k.allocation,k.worker,k.generation)}
fn decode(s:&str,seq:u64)->io::Result<Event>{let p:Vec<_>=s.split_whitespace().collect();if p.len()!=7||p[0].parse::<u64>().ok()!=Some(seq){return Err(bad())}let k=Identity{epoch:p[2].parse().map_err(|_|bad())?,allocation:p[3].parse().map_err(|_|bad())?,worker:p[4].parse().map_err(|_|bad())?,generation:p[5].parse().map_err(|_|bad())?};let b=p[6].parse::<u64>().map_err(|_|bad())?;let e=match(p[1],b){("A",b)=>Event::Admit(k,b),("C",0)=>Event::Cancel(k),("O",0)=>Event::SimulatedObservation(k),("R",0)=>Event::SimulatedReturn(k),_=>return Err(bad())};if encode(seq,e)!=s{return Err(bad())}Ok(e)}
pub struct Journal{root:PathBuf,state:State,next:u64,poisoned:bool}
impl Journal{
 pub fn open(root:&Path)->io::Result<Self>{let mut names=Vec::new();for entry in fs::read_dir(root)?{let e=entry?;let n=e.file_name().into_string().map_err(|_|bad())?;if !e.file_type()?.is_file(){return Err(bad())}names.push(n)}names.sort();let mut state=State::default();let mut next=1u64;for n in names{if n!=format!("record-{next:020}"){return Err(bad())}let s=fs::read_to_string(root.join(n))?;state.apply(decode(&s,next)?)?;if !state.conserved(){return Err(bad())}next=next.checked_add(1).ok_or_else(bad)?;}Ok(Self{root:root.into(),state,next,poisoned:false})}
 pub fn state(&self)->&State{&self.state}
 /// Caller must enforce exclusive ownership. Any I/O failure poisons this handle.
 pub fn append(&mut self,event:Event)->io::Result<()>{if self.poisoned{return Err(bad())}let mut candidate=self.state.clone();candidate.apply(event)?;if !candidate.conserved(){return Err(bad())}let after=self.next.checked_add(1).ok_or_else(bad)?;self.poisoned=true;let mut f=OpenOptions::new().create_new(true).write(true).open(self.root.join(format!("record-{:020}",self.next)))?;f.write_all(encode(self.next,event).as_bytes())?;f.sync_all()?;fs::File::open(&self.root)?.sync_all()?;self.state=candidate;self.next=after;self.poisoned=false;Ok(())}
}
