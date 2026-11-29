//! SI-002 controlled interruption derivative of SI-001. .dlw
use std::{fs,io::{self,Read,Write},path::{Path,PathBuf},process::{Command,Stdio}};
use crate::{admission_history::History,custody_lock::CustodyLock};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"request evidence denied")}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn hash(prev:&str,body:&str)->io::Result<String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;let mut w=p.stdin.take().ok_or_else(bad)?;
 w.write_all(b"PHOTON16-SI001-V1\0")?;w.write_all(prev.as_bytes())?;w.write_all(body.as_bytes())?;drop(w);let o=p.wait_with_output()?;
 if !o.status.success(){return Err(bad())}let s=std::str::from_utf8(&o.stdout).map_err(|_|bad())?;let h=s.split_whitespace().next().ok_or_else(bad)?;if h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}Ok(h.into())
}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct Receipt{pub id:String,pub worker:u8,pub bytes:u64,pub epoch:u64,pub allocation:u64,pub generation:u64,pub seq:u64,pub digest:String}
pub struct Journal{_guard:CustodyLock,dir:PathBuf,state:History,head:String,requests:std::collections::BTreeMap<String,Receipt>,poisoned:bool}
impl Journal{
 pub fn open(root:&Path)->io::Result<Self>{
 let guard=CustodyLock::acquire(root)?;let dir=root.join("requests");let mut n=0u64;
 for e in fs::read_dir(&dir)?{let e=e?;let s=e.file_name().into_string().map_err(|_|bad())?;let i:u64=s.strip_prefix("req-").ok_or_else(bad)?.parse().map_err(|_|bad())?;if i==0||s!=format!("req-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}n=n.checked_add(1).ok_or_else(bad)?;}
 let mut j=Self{_guard:guard,dir,state:History::default(),head:"0".repeat(64),requests:Default::default(),poisoned:false};
 for i in 1..=n{let mut s=String::new();fs::File::open(j.dir.join(format!("req-{i:020}")))?.take(453).read_to_string(&mut s)?;if s.len()>452{return Err(bad())}
 let (header,body)=s.split_once('\n').ok_or_else(bad)?;let (id,line)=body.split_once('\n').ok_or_else(bad)?;if !token(id)||line.len()>256||j.requests.contains_key(id){return Err(bad())}
 let next=hash(&j.head,body)?;if header!=format!("{} {next}",j.head){return Err(bad())}
 let r=j.validate(id,line,&next)?;j.state.apply(line)?;j.head=next;j.requests.insert(id.into(),r);
 }Ok(j)
 }
 fn validate(&self,id:&str,line:&str,digest:&str)->io::Result<Receipt>{
 let p:Vec<_>=line.split_whitespace().collect();if p.len()!=7||p[1]!="A"{return Err(bad())}
 let worker=p[4].parse().map_err(|_|bad())?;let bytes=p[6].parse().map_err(|_|bad())?;let k=self.state.propose(worker,bytes)?;let seq=self.state.records.checked_add(1).ok_or_else(bad)?;
 if line!=format!("{seq} A {} {} {} {} {bytes}\n",k.epoch,k.allocation,k.worker,k.generation){return Err(bad())}
 Ok(Receipt{id:id.into(),worker,bytes,epoch:k.epoch,allocation:k.allocation,generation:k.generation,seq,digest:digest.into()})
 }
 pub fn admit(&mut self,id:&str,worker:u8,bytes:u64,interrupt:u8)->io::Result<(Receipt,bool)>{
 if interrupt>5||self.poisoned||!token(id){return Err(bad())}if let Some(r)=self.requests.get(id){if r.worker==worker&&r.bytes==bytes{return Ok((r.clone(),false))}return Err(bad())}
 let k=self.state.propose(worker,bytes)?;let seq=self.state.records.checked_add(1).ok_or_else(bad)?;let line=format!("{seq} A {} {} {} {} {bytes}\n",k.epoch,k.allocation,k.worker,k.generation);
 let body=format!("{id}\n{line}");let next=hash(&self.head,&body)?;let r=self.validate(id,&line,&next)?;let mut candidate=self.state.clone();candidate.apply(&line)?;
 if interrupt==1{std::process::exit(71)}
 self.poisoned=true;let mut f=fs::OpenOptions::new().write(true).create_new(true).open(self.dir.join(format!("req-{seq:020}")))?;let envelope=format!("{} {}\n{}",self.head,next,body);
 if interrupt==2{std::process::exit(72)}
 if interrupt==3{f.write_all(&envelope.as_bytes()[..64])?;std::process::exit(73)}
 f.write_all(envelope.as_bytes())?;
 if interrupt==4{std::process::exit(74)}
 f.sync_all()?;fs::File::open(&self.dir)?.sync_all()?;
 if interrupt==5{std::process::exit(75)}
 self.state=candidate;self.head=next;self.requests.insert(id.into(),r.clone());self.poisoned=false;Ok((r,true))
 }
 pub fn state(&self)->&History{&self.state}
 pub fn head(&self)->&str{&self.head}
}
