//! TX-003 derivative: controlled interruption boundaries. .dlw
use std::{fs,io::{self,Read,Write},path::{Path,PathBuf},process::{Command,Stdio}};
use crate::{checkpoint_history::History,custody_lock::CustodyLock};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid transaction")}
fn hash(prev:&str,line:&str)->io::Result<String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
 let mut w=p.stdin.take().ok_or_else(bad)?;w.write_all(b"PHOTON16-TX001-V1\0")?;w.write_all(prev.as_bytes())?;w.write_all(line.as_bytes())?;drop(w);
 let o=p.wait_with_output()?;if !o.status.success(){return Err(bad())}let s=std::str::from_utf8(&o.stdout).map_err(|_|bad())?;let h=s.split_whitespace().next().ok_or_else(bad)?;
 if h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}Ok(h.into())
}
pub struct Journal{_guard:CustodyLock,dir:PathBuf,state:History,head:String,poisoned:bool}
impl Journal{
 pub fn open(root:&Path)->io::Result<Self>{
 let guard=CustodyLock::acquire(root)?;let dir=root.join("transactions");let mut count=0u64;
 for e in fs::read_dir(&dir)?{let e=e?;let n=e.file_name().into_string().map_err(|_|bad())?;let i=n.strip_prefix("tx-").ok_or_else(bad)?.parse::<u64>().map_err(|_|bad())?;if i==0||n!=format!("tx-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}count=count.checked_add(1).ok_or_else(bad)?;}
 let mut state=History::default();let mut head="0".repeat(64);
 for i in 1..=count{let mut s=String::new();fs::File::open(dir.join(format!("tx-{i:020}")))?.take(388).read_to_string(&mut s)?;
 if s.len()>387{return Err(bad())}let (header,line)=s.split_once('\n').ok_or_else(bad)?;if line.len()>256{return Err(bad())}
 let next=hash(&head,line)?;if header!=format!("{head} {next}"){return Err(bad())}state.apply(line)?;head=next;}
 Ok(Self{_guard:guard,dir,state,head,poisoned:false})
 }
 pub fn state(&self)->&History{&self.state}
 pub fn head(&self)->&str{&self.head}
 pub fn append(&mut self,line:&str,interrupt:u8)->io::Result<()>{
 if self.poisoned||line.len()>256{return Err(bad())}let mut candidate=self.state.clone();candidate.apply(line)?;
 let next=hash(&self.head,line)?;let body=format!("{} {}\n{}",self.head,next,line);
 if interrupt==1{std::process::exit(71)}
 self.poisoned=true;let mut f=fs::OpenOptions::new().write(true).create_new(true).open(self.dir.join(format!("tx-{:020}",candidate.records)))?;
 if interrupt==2{std::process::exit(72)}
 if interrupt==3{f.write_all(&body.as_bytes()[..64])?;std::process::exit(73)}
 f.write_all(body.as_bytes())?;
 if interrupt==4{std::process::exit(74)}
 f.sync_all()?;fs::File::open(&self.dir)?.sync_all()?;
 if interrupt==5{std::process::exit(75)}
 self.state=candidate;self.head=next;self.poisoned=false;Ok(())
 }
}
