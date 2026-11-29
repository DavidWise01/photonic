//! PS-006 Linux process observation; read-only, no recovery authority. .dlw
use std::{fs,io::{self,Read},path::Path};
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ProcessIdentity{pub boot:String,pub namespace:String,pub pid:u32,pub start:u64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Observation{Matching,ExitedState,IdentityMismatch,NotVisible,Unavailable}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid process evidence")}
fn read(path:&Path,limit:u64)->io::Result<String>{let mut s=String::new();fs::File::open(path)?.take(limit+1).read_to_string(&mut s)?;if s.len() as u64>limit{return Err(bad())}Ok(s)}
fn context()->io::Result<(String,String)>{let boot=read(Path::new("/proc/sys/kernel/random/boot_id"),128)?.trim().to_string();if boot.len()!=36||!boot.bytes().all(|b|b.is_ascii_hexdigit()||b==b'-'){return Err(bad())}let ns=fs::read_link("/proc/self/ns/pid")?.into_os_string().into_string().map_err(|_|bad())?;Ok((boot,ns))}
pub fn parse_stat(s:&str,pid:u32)->io::Result<(char,u64)>{
 let (prefix,rest)=s.rsplit_once(") ").ok_or_else(bad)?;
 let (p,_)=prefix.split_once(" (").ok_or_else(bad)?;
 if p.parse::<u32>().ok()!=Some(pid){return Err(bad())}
 let mut fields=rest.split_whitespace();let state=fields.next().ok_or_else(bad)?;if state.len()!=1{return Err(bad())}
 let start=fields.nth(18).ok_or_else(bad)?.parse::<u64>().map_err(|_|bad())?;
 Ok((state.chars().next().ok_or_else(bad)?,start))
}
pub fn capture(pid:u32)->io::Result<ProcessIdentity>{if pid==0{return Err(bad())}let (boot,namespace)=context()?;let (_,start)=parse_stat(&read(Path::new(&format!("/proc/{pid}/stat")),8192)?,pid)?;Ok(ProcessIdentity{boot,namespace,pid,start})}
pub fn observe(k:&ProcessIdentity)->Observation{
 let Ok((boot,namespace))=context()else{return Observation::Unavailable};
 if boot!=k.boot||namespace!=k.namespace{return Observation::IdentityMismatch}
 let s=match read(Path::new(&format!("/proc/{}/stat",k.pid)),8192){Ok(s)=>s,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Observation::NotVisible,Err(_)=>return Observation::Unavailable};
 match parse_stat(&s,k.pid){Ok((_,start)) if start!=k.start=>Observation::IdentityMismatch,Ok(('Z'|'X'|'x',_))=>Observation::ExitedState,Ok(_)=>Observation::Matching,Err(_)=>Observation::Unavailable}
}
