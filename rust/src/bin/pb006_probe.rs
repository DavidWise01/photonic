//! PB-006 bounded retained publication evidence probe. No repair or admission. .dlw
#[path="../derived_transaction_inventory.rs"] mod inventory;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"evidence denied")}
fn read(p:&Path)->io::Result<Option<String>>{
 let m=match fs::symlink_metadata(p){Ok(m)=>m,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)};
 if !m.is_file()||m.len()>4096{return Err(bad())}
 let mut s=String::new();fs::File::open(p)?.take(4097).read_to_string(&mut s)?;
 if s.len() as u64!=m.len(){return Err(bad())}Ok(Some(s))
}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn probe(root:&Path,custody:&Path,external:&Path,n:u64)->io::Result<&'static str>{
 if n==0||n>1024{return Err(bad())}
 let get=|p:&Path,name:&str|read(&p.join(name));
 let reserve=get(external,&format!("publication-reserved-{n:020}"))?;
 let used=get(external,&format!("publication-consumed-{n:020}"))?;
 let ack=get(external,&format!("publication-acknowledged-{n:020}"))?;
 let high=get(external,"publication-highwater")?;
 let cp=get(custody,&format!("checkpoint-{n:020}"))?;
 let obs=get(root,&format!("observation-{n:020}"))?;
 let transition=get(custody,&format!("transition-{n:020}"))?;
 let r=reserve.ok_or_else(bad)?;
 let p:Vec<_>=r.split('\n').collect();
 if p.len()!=11||p[0]!="PB001-PUBLICATION-V1"||p[2]!=n.to_string()||!p[3..10].iter().all(|x|digest(x))||!p[10].is_empty(){return Err(bad())}
 let pp=inventory::hash("PHOTON16-PB001-PUBLICATION",&r);
 let consumed=format!("PB003-CONSUMED-V1\n{n}\n{pp}\n");
 let acknowledged=format!("PB004-ACK-V1\n{n}\n{pp}\n{}\n",p[7]);
 let anchored=format!("PB004-HIGHWATER-V1\n{n}\n{pp}\n{}\n",p[7]);
 if used.as_ref().is_some_and(|s|s!=&consumed)||ack.as_ref().is_some_and(|s|s!=&acknowledged){return Err(bad())}
 let h=high.as_deref().ok_or_else(bad)?;
 let hp:Vec<_>=h.split('\n').collect();
 if hp.len()!=5||hp[0]!="PB004-HIGHWATER-V1"||!digest(hp[2])||!digest(hp[3])||!hp[4].is_empty(){return Err(bad())}
 let hn:u64=hp[1].parse().map_err(|_|bad())?;
 if hp[1]!=hn.to_string()||!(hn==n-1||hn==n){return Err(bad())}
 if hn==n&&h!=anchored{return Err(bad())}
 if hn==n-1&&hp[2]!=p[9]{return Err(bad())}
 if let Some(c)=cp.as_ref(){if inventory::hash("PHOTON16-SC001-CHECKPOINT",c)!=p[7]{return Err(bad())}}
 if let Some(o)=obs.as_ref(){if inventory::hash("PHOTON16-ST002-INTENT",o)!=p[6]{return Err(bad())}}
 let complete=cp.is_some()&&obs.is_some()&&transition.is_some();
 match (used.is_some(),complete,ack.is_some(),hn==n){
 (false,false,false,false) if cp.is_none()&&obs.is_none()&&transition.is_none()=>Ok("RESERVED"),
 (true,false,false,false)=>Ok("CONSUMED_PARTIAL_OR_UNPUBLISHED"),
 (true,true,false,false)=>Ok("PUBLICATION_ARTIFACTS_PRESENT_UNACKNOWLEDGED"),
 (true,true,true,false)=>Ok("ACKNOWLEDGED_UNANCHORED"),
 (true,true,true,true)=>Ok("ANCHOR_MATCH_CANDIDATE"),
 _=>Err(bad())
 }
}
fn main(){
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=5{eprintln!("usage: pb006_probe ROOT CUSTODY EXTERNAL SEQUENCE");std::process::exit(2)}
 let result=a[4].parse::<u64>().map_err(|_|bad()).and_then(|n|probe(Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]),n));
 match result{Ok(s)=>println!("{s} SNAPSHOT_UNVERIFIED AUTHORITY_HOLD REISSUE_DENIED"),Err(e)=>{eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
}
