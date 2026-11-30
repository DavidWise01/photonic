//! TA-004 clean-boundary suffix verification; caller-pinned checkpoint, unread prefix unverified. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
use std::{fs,io::{self,Read,Write},path::Path,collections::BTreeSet};
use admission_history::History;
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"suffix denied")}
fn hash(b:&[u8])->String{portable_sha256::sha256(b).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn write(root:&Path,out:&Path,data:&str)->io::Result<()>{let parent=out.parent().ok_or_else(bad)?.canonicalize()?;if parent.starts_with(root.canonicalize()?){return Err(bad())}let mut f=fs::OpenOptions::new().create_new(true).write(true).open(out)?;f.write_all(data.as_bytes())?;f.sync_all()?;fs::File::open(parent)?.sync_all()}
fn record(root:&Path,i:u64,head:&str)->io::Result<(String,String,String)>{let s=read(&root.join("requests").join(format!("req-{i:020}")),452)?;let (header,body)=s.split_once('\n').ok_or_else(bad)?;let(prev,next)=header.split_once(' ').ok_or_else(bad)?;let(id,line)=body.split_once('\n').ok_or_else(bad)?;if prev!=head||!digest(next)||!token(id)||hash(format!("PHOTON16-SI003-V1\0{prev}{body}").as_bytes())!=next{return Err(bad())}Ok((id.into(),line.into(),next.into()))}
fn checkpoint(h:&History,head:&str,ids:&BTreeSet<String>)->io::Result<String>{let s=format!("TA004-V1\n{head}\n{}{}",h.checkpoint()?,ids.iter().map(|x|format!("{x}\n")).collect::<String>());if s.len()>1048576{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()<4{return Err(bad())}let root=Path::new(&a[1]);
 if a[2]=="seal"&&a.len()==4{let j=multiepoch_request_journal::Journal::open(root)?;let mut ids=BTreeSet::new();let mut head="0".repeat(64);for i in 1..=j.state().records{let(id,line,next)=record(root,i,&head)?;if line.split_whitespace().nth(1)==Some("A")&&!ids.insert(id){return Err(bad())}head=next;}if head!=j.head(){return Err(bad())}let s=checkpoint(j.state(),&head,&ids)?;write(root,Path::new(&a[3]),&s)?;println!("CHECKPOINT {} AUTHORITY_HOLD",hash(s.as_bytes()));return Ok(())}
 if a[2]!="extend"||a.len()!=6{return Err(bad())}
 let _lock=custody_lock::CustodyLock::acquire(root)?;
 let old=read(Path::new(&a[3]),1048576)?;if hash(old.as_bytes())!=a[4]||!old.ends_with('\n'){return Err(bad())}
 let mut parts=old.splitn(4,'\n');if parts.next()!=Some("TA004-V1"){return Err(bad())}let mut head=parts.next().ok_or_else(bad)?.to_string();if !digest(&head){return Err(bad())}let mut h=History::restore(&format!("{}\n",parts.next().ok_or_else(bad)?))?;let mut ids=BTreeSet::new();for id in parts.next().ok_or_else(bad)?.lines(){if !token(id)||!ids.insert(id.to_string()){return Err(bad())}}if ids.len() as u128!=h.admitted||checkpoint(&h,&head,&ids)?!=old{return Err(bad())}
 let start=h.records;let mut count=0u64;for e in fs::read_dir(root.join("requests"))?{let e=e?;let n=e.file_name().into_string().map_err(|_|bad())?;let i=n.strip_prefix("req-").ok_or_else(bad)?.parse::<u64>().map_err(|_|bad())?;if i==0||n!=format!("req-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}count=count.checked_add(1).ok_or_else(bad)?;}if count<=start{return Err(bad())}
 let mut active:[Option<String>;3]=[None,None,None];
 for i in start+1..=count{let(id,line,next)=record(root,i,&head)?;let p:Vec<_>=line.split_whitespace().collect();if p.len()!=7{return Err(bad())}let w:usize=p[4].parse().map_err(|_|bad())?;if w>=3{return Err(bad())}if p[1]=="A"{if !ids.insert(id.clone())||active[w].is_some(){return Err(bad())}let epoch:u64=p[2].parse().map_err(|_|bad())?;let allocation:u64=p[3].parse().map_err(|_|bad())?;let generation:u64=p[5].parse().map_err(|_|bad())?;let bytes:u64=p[6].parse().map_err(|_|bad())?;let expected=h.propose(w as u8,bytes)?;if epoch==expected.epoch{if allocation!=expected.allocation||generation!=expected.generation{return Err(bad())}}else if epoch!=h.epoch.checked_add(1).ok_or_else(bad)?||h.active()!=0||allocation!=1||generation!=1{return Err(bad())}active[w]=Some(id);}else{if active[w].as_deref()!=Some(id.as_str()){return Err(bad())}if p[1]=="R"{active[w]=None;}}h.apply(&line)?;head=next;}
 let s=checkpoint(&h,&head,&ids)?;write(root,Path::new(&a[5]),&s)?;println!("SUFFIX_CANDIDATE PREVIOUS {} NEXT {} READS {} PREFIX_BYTES_UNVERIFIED AUTHORITY_HOLD",a[4],hash(s.as_bytes()),count-start);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
