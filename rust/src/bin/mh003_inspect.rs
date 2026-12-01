//! MH-003 fixed journal interruption classifier, observation only. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"reconciliation denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn read(p:&Path,cap:u64)->io::Result<Option<String>>{let m=match fs::symlink_metadata(p){Ok(m)=>m,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)};if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(Some(s))}
fn required(p:&Path,cap:u64)->io::Result<String>{read(p,cap)?.ok_or_else(bad)}
fn present(p:&Path,cap:u64,expected:&str)->io::Result<bool>{match read(p,cap)?{None=>Ok(false),Some(s) if s==expected=>Ok(true),_=>Err(bad())}}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=8||!digest(&a[7]){return Err(bad())}
 let root=Path::new(&a[1]);let custody=Path::new(&a[2]);let r=fs::canonicalize(root)?;let c=fs::canonicalize(custody)?;if r.starts_with(&c)||c.starts_with(&r){return Err(bad())}
 // Require pre-existing lock files: do not create artifacts in an unprovisioned directory.
 for d in [root,custody]{if required(&d.join("custody.lock"),0)?!=""{return Err(bad())}}
 let _lock=custody_lock::CustodyLock::acquire(root)?;let _custody=custody_lock::CustodyLock::acquire(custody)?;
 let old=required(Path::new(&a[3]),256)?;let intent=required(Path::new(&a[4]),1280)?;let reservation=required(Path::new(&a[5]),1024)?;let journal=required(Path::new(&a[6]),1024)?;
 if inventory::hash("PHOTON16-MH003-JOURNAL",&journal)!=a[7]{return Err(bad())}
 let j:Vec<_>=journal.split('\n').collect();if j.len()!=11||j[0]!="MH002-COMMIT-V1"||!j[10].is_empty()||![j[2],j[4],j[5],j[6],j[7],j[8]].iter().all(|v|digest(v)){return Err(bad())}
 let k=num(j[1])?;let seq=num(j[3])?;let bytes=num(j[9])?;if k.checked_add(1)!=Some(seq)||seq>1024{return Err(bad())}
 let p:Vec<_>=intent.split('\n').collect();let o:Vec<_>=old.split('\n').collect();
 if o.len()!=4||o[0]!="ST002-STATE-V1"||num(o[1])?!=k||!digest(o[2])||!o[3].is_empty()||p.len()!=11||p[0]!="ST002-INTENT-V1"||p[1]!=inventory::hash("PHOTON16-ST002-STATE",&old)||!digest(p[2])||p[3]!="PHOTON16-ST001-V1"||p[4]!=o[2]||num(p[5])?!=seq||!digest(p[6])||!p[10].is_empty()||!p[7..10].iter().all(|x|*x=="unavailable"||*x=="invalid"||digest(x)){return Err(bad())}
 let batch=p[3..].join("\n");if inventory::hash("PHOTON16-ST001-BATCH",&batch)!=p[2]||inventory::hash("PHOTON16-ST002-INTENT",&intent)!=j[5]||inventory::hash("PHOTON16-SA002-RESERVATION",&reservation)!=j[6]{return Err(bad())}
 let successor=format!("ST002-STATE-V1\n{seq}\n{}\n",p[2]);if inventory::hash("PHOTON16-ST002-STATE",&successor)!=j[7]{return Err(bad())}
 let checkpoint=format!("SC001-CHECKPOINT-V1\n{}\n{seq}\n{}\n{}\n{bytes}\n",j[2],j[7],j[8]);if inventory::hash("PHOTON16-SC001-CHECKPOINT",&checkpoint)!=j[4]{return Err(bad())}
 let oldhigh=format!("SC005-HIGHWATER-V1\n{k}\n{}\n",j[2]);let newhigh=format!("SC005-HIGHWATER-V1\n{seq}\n{}\n",j[4]);let marker=format!("ST003-USED-V1\n{seq}\n{}\n",j[5]);
 let s=required(&root.join("state"),256)?;let h=required(&custody.join("highwater"),256)?;
 let state=if s==old{0}else if s==successor{1}else{return Err(bad())};let high=if h==oldhigh{0}else if h==newhigh{1}else{return Err(bad())};
 let paths=[(custody.join("commit.pending"),1024,journal.as_str()),(custody.join(format!("checkpoint-{seq:020}")),1024,checkpoint.as_str()),(custody.join("highwater.pending"),256,newhigh.as_str()),(root.join("intent.pending"),1280,intent.as_str()),(root.join(format!("observation-{seq:020}")),1280,intent.as_str()),(root.join(format!("used-{}",p[6])),100,marker.as_str()),(root.join("state.pending"),256,successor.as_str()),(custody.join(format!("transition-{seq:020}")),1024,journal.as_str())];
 let mut mask=0u16;for (i,(path,cap,expected)) in paths.iter().enumerate(){if present(path,*cap,expected)?{mask|=1<<i;}}
 let result=match(state,high,mask){
 (0,0,8)=>"PREPARED_NO_JOURNAL",
 (0,0,9)=>"JOURNAL_RETAINED",
 (0,0,11)=>"CHECKPOINT_STAGED",
 (0,0,15)=>"HIGHWATER_STAGED",
 (0,0,31)=>"EVIDENCE_RETAINED",
 (0,0,63)=>"CHALLENGE_CONSUMED",
 (0,0,127)=>"SUCCESSOR_STAGED",
 (1,0,63)=>"STATE_PUBLISHED_CLEANUP_PENDING",
 (1,0,55)=>"STATE_PUBLISHED_HIGHWATER_PENDING",
 (1,1,51)=>"HIGHWATER_PUBLISHED",
 (1,1,179)=>"RECEIPT_RETAINED_CLEANUP_PENDING",
 (1,1,178)=>"COMPLETE",
 _=>"CONTRADICTORY"};
 // A clean published state must also agree with a complete reconstructed inventory.
 if state==1&&mask&8==0&&result!="CONTRADICTORY"{let i=inventory::scan(root)?;if i.staged!=0||i.records!=seq||i.state_pin!=j[7]||i.inventory_pin!=j[8]||i.retained!=bytes{return Err(bad())}}
 println!("RECONCILIATION {result} STATE {state} HIGHWATER {high} MASK {mask} OBSERVATION_ONLY RECOVERY_AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
