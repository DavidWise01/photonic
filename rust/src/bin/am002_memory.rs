//! AM-002 instrumented AM-001 derivative; requested heap bytes, not physical memory. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"ancestral evidence denied")}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn read(dir:&Path,i:u64)->io::Result<String>{let p=dir.join(format!("req-{i:020}"));if !fs::symlink_metadata(&p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(453).read_to_string(&mut s)?;if s.len()>452{return Err(bad())}Ok(s)}
fn split(s:&str)->io::Result<(&str,&str,&str)>{let(h,b)=s.split_once('\n').ok_or_else(bad)?;let(id,line)=b.split_once('\n').ok_or_else(bad)?;if !token(id)||line.len()>256{return Err(bad())}Ok((h,id,line))}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=3||!token(&a[2]){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;let dir=root.join("requests");let mut n=0u64;
 for e in fs::read_dir(&dir)?{let e=e?;let s=e.file_name().into_string().map_err(|_|bad())?;let i:u64=s.strip_prefix("req-").ok_or_else(bad)?.parse().map_err(|_|bad())?;if i==0||s!=format!("req-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}n=n.checked_add(1).ok_or_else(bad)?;}
 let mut state=admission_history::History::default();let mut head="0".repeat(64);let mut receipt=None::<String>;let mut reads=0u128;
 let mut active:[Option<String>;3]=[None,None,None];
 for i in 1..=n{let s=read(&dir,i)?;reads+=1;let(header,id,line)=split(&s)?;let msg=format!("PHOTON16-SI003-V1\0{head}{id}\n{line}");let next=hex(&portable_sha256::sha256(msg.as_bytes()));if header!=format!("{head} {next}"){return Err(bad())}
 let p:Vec<_>=line.split_whitespace().collect();if p.len()!=7{return Err(bad())}let worker:usize=p[4].parse().map_err(|_|bad())?;if worker>=3{return Err(bad())}
 if p[1]=="A"{
 for k in 1..i{let prev=read(&dir,k)?;reads+=1;let(_,old,l)=split(&prev)?;if old==id&&l.split_whitespace().nth(1)==Some("A"){return Err(bad())}}
 let bytes:u64=p[6].parse().map_err(|_|bad())?;let epoch:u64=p[2].parse().map_err(|_|bad())?;let mut key=state.propose(worker as u8,bytes)?;
 if epoch>state.epoch.max(1){if state.active()!=0||Some(epoch)!=state.epoch.checked_add(1){return Err(bad())}key.epoch=epoch;key.allocation=1;key.generation=1;}
 if line!=format!("{i} A {} {} {} {} {bytes}\n",key.epoch,key.allocation,key.worker,key.generation){return Err(bad())}
 active[worker]=Some(id.into());if id==a[2]{receipt=Some(format!("FOUND {id} {} {} {} {} {i} {next}",key.epoch,key.allocation,key.worker,key.generation));}
 }else{if !["C","O","R"].contains(&p[1])||active[worker].as_deref()!=Some(id){return Err(bad())}if p[1]=="R"{active[worker]=None;}}
 state.apply(line)?;head=next;
 }
 println!("{}",receipt.unwrap_or_else(||"NOT_FOUND".into()));println!("STATE {n} {} {} {head} READS {reads} AUTHORITY_HOLD",state.epoch,state.reserved);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}let peak=PEAK.load(Ordering::Relaxed);let live=LIVE.load(Ordering::Relaxed);let calls=CALLS.load(Ordering::Relaxed);eprintln!("HEAP_PEAK {peak} HEAP_LIVE {live} ALLOC_CALLS {calls}");}

use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicUsize,Ordering};
struct Meter;
static LIVE:AtomicUsize=AtomicUsize::new(0);
static PEAK:AtomicUsize=AtomicUsize::new(0);
static CALLS:AtomicUsize=AtomicUsize::new(0);
fn add(n:usize){let v=LIVE.fetch_add(n,Ordering::Relaxed)+n;PEAK.fetch_max(v,Ordering::Relaxed);CALLS.fetch_add(1,Ordering::Relaxed);}
unsafe impl GlobalAlloc for Meter{
 unsafe fn alloc(&self,l:Layout)->*mut u8{let p=unsafe{System.alloc(l)};if !p.is_null(){add(l.size())}p}
 unsafe fn alloc_zeroed(&self,l:Layout)->*mut u8{let p=unsafe{System.alloc_zeroed(l)};if !p.is_null(){add(l.size())}p}
 unsafe fn dealloc(&self,p:*mut u8,l:Layout){LIVE.fetch_sub(l.size(),Ordering::Relaxed);unsafe{System.dealloc(p,l)}}
 unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8{let q=unsafe{System.realloc(p,l,n)};if !q.is_null(){LIVE.fetch_sub(l.size(),Ordering::Relaxed);add(n)}q}
}
#[global_allocator]static ALLOC:Meter=Meter;
