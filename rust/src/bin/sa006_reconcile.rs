//! SA-006 reservation-bound interruption classification under cooperative custody lock. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"inspection denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn hash(d:&str,s:&str)->String{portable_sha256::sha256(format!("{d}\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<Option<String>>{let m=match fs::symlink_metadata(p){Ok(m)=>m,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)};if !m.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(Some(s))}
fn inspect(root:&Path,old:&str,intent:&str)->io::Result<&'static str>{
 let mut p=intent.splitn(4,'\n');if p.next()!=Some("ST002-INTENT-V1")||p.next()!=Some(hash("PHOTON16-ST002-STATE",old).as_str()){return Err(bad())}
 let bp=p.next().ok_or_else(bad)?;let batch=p.next().ok_or_else(bad)?;
 let st:Vec<_>=old.split('\n').collect();let b:Vec<_>=batch.split('\n').collect();
 if st.len()!=4||st[0]!="ST002-STATE-V1"||!digest(st[2])||!st[3].is_empty()||b.len()!=8||b[0]!="PHOTON16-ST001-V1"||b[1]!=st[2]||!b[7].is_empty()||!digest(b[3])||!b[4..7].iter().all(|x|*x=="unavailable"||*x=="invalid"||digest(x))||!digest(bp)||hash("PHOTON16-ST001-BATCH",batch)!=bp{return Err(bad())}
 let n=num(st[1])?;let seq=num(b[2])?;if n.checked_add(1)!=Some(seq)||(n==0)!=(st[2]=="0".repeat(64)){return Err(bad())}
 let next=format!("ST002-STATE-V1\n{seq}\n{bp}\n");let ip=hash("PHOTON16-ST002-INTENT",intent);let marker=format!("ST003-USED-V1\n{seq}\n{ip}\n");
 let current=read(&root.join("state"),256)?;let pending=read(&root.join("intent.pending"),1280)?;let ev=read(&root.join(format!("observation-{seq:020}")),1280)?;let used=read(&root.join(format!("used-{}",b[3])),256)?;let temp=read(&root.join("state.pending"),256)?;
 if pending.as_deref().is_some_and(|v|v!=intent)||ev.as_deref().is_some_and(|v|v!=intent)||used.as_deref().is_some_and(|v|v!=marker)||temp.as_deref().is_some_and(|v|v!=next){return Ok("CONTRADICTORY")}
 let flags=(pending.is_some(),ev.is_some(),used.is_some(),temp.is_some());
 if current.as_deref()==Some(old){return Ok(match flags{(false,false,false,false)=>"NOT_PREPARED",(true,false,false,false)=>"PREPARED",(true,true,false,false)=>"EVIDENCE_RETAINED",(true,true,true,false)=>"CHALLENGE_CONSUMED",(true,true,true,true)=>"SUCCESSOR_STAGED",_=>"CONTRADICTORY"})}
 if current.as_deref()==Some(next.as_str()){return Ok(match flags{(true,true,true,false)=>"PUBLISHED_CLEANUP_PENDING",(false,true,true,false)=>"COMMITTED",_=>"CONTRADICTORY"})}
 Ok("CONTRADICTORY")
}


#[path="../transaction_retention.rs"]mod retention;
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=9||!a[5..9].iter().all(|x|digest(x)){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let old=read(Path::new(&a[2]),256)?.ok_or_else(bad)?;
 let intent=read(Path::new(&a[3]),1280)?.ok_or_else(bad)?;
 let env=read(Path::new(&a[4]),1024)?.ok_or_else(bad)?;
 if hash("PHOTON16-ST002-STATE",&old)!=a[5]||hash("PHOTON16-ST002-INTENT",&intent)!=a[6]||hash("PHOTON16-SA002-RESERVATION",&env)!=a[8]{return Err(bad())}
 let e:Vec<_>=env.split('\n').collect();if e.len()!=11||e[0]!="SA002-RESERVATION-V1"||e[1]!=a[5]||e[2]!=a[7]||e[3]!=a[6]||!e[10].is_empty(){return Err(bad())}
 let st:Vec<_>=old.split('\n').collect();if st.len()!=4{return Err(bad())}
 let r=num(e[4])?;let s=num(e[5])?;let n=num(e[6])?;
 if s!=intent.len() as u64||n!=num(st[1])?||num(e[7])?!=retention::MAX_BYTES||num(e[8])?!=retention::MAX_RECORDS{return Err(bad())}
 let (d,peak)=retention::admit(r,s,n,s);if d!=retention::Decision::Admit||num(e[9])?!=peak{return Err(bad())}
 let result=inspect(root,&old,&intent)?;
 println!("RESERVATION_CLASSIFICATION {result} RESERVATION {} PEAK {peak} HISTORICAL_INVENTORY_UNVERIFIED OBSERVATION_ONLY AUTHORITY_HOLD",a[8]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
