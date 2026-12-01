//! SA-001 bounded cooperative inventory replay. No commit authority. .dlw
#[path="portable_sha256.rs"]mod portable_sha256;
use std::{collections::BTreeSet,fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"inventory denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
pub fn hash(d:&str,s:&str)->String{portable_sha256::sha256(format!("{d}\0{s}").as_bytes()).iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn parse_state(s:&str)->io::Result<(u64,&str)>{let p:Vec<_>=s.split('\n').collect();if p.len()!=4||p[0]!="ST002-STATE-V1"||!digest(p[2])||!p[3].is_empty(){return Err(bad())}let n=num(p[1])?;if (n==0)!=(p[2]=="0".repeat(64)){return Err(bad())}Ok((n,p[2]))}
fn parse_intent<'a>(s:&'a str,old:&str)->io::Result<(&'a str,&'a str,u64)>{
 let (n,head)=parse_state(old)?;let mut p=s.splitn(4,'\n');
 if p.next()!=Some("ST002-INTENT-V1")||p.next()!=Some(hash("PHOTON16-ST002-STATE",old).as_str()){return Err(bad())}
 let bp=p.next().ok_or_else(bad)?;let b=p.next().ok_or_else(bad)?;let q:Vec<_>=b.split('\n').collect();
 if !digest(bp)||b.len()>1024||hash("PHOTON16-ST001-BATCH",b)!=bp||q.len()!=8||q[0]!="PHOTON16-ST001-V1"||q[1]!=head||!digest(q[3])||!q[7].is_empty()||!q[4..7].iter().all(|x|*x=="unavailable"||*x=="invalid"||digest(x)){return Err(bad())}
 let seq=num(q[2])?;if n.checked_add(1)!=Some(seq){return Err(bad())}Ok((bp,q[3],seq))
}
pub struct Inventory{pub retained:u64,pub staged:u64,pub records:u64,pub state_pin:String,pub inventory_pin:String}
// Caller must hold the shared custody lock throughout. Dedicated directory only.
pub fn scan(root:&Path)->io::Result<Inventory>{
 let state=read(&root.join("state"),256)?;let (n,_)=parse_state(&state)?;if n>1024{return Err(bad())}
 let mut expected=BTreeSet::new();expected.insert("state".to_string());expected.insert("custody.lock".to_string());
 let lock=read(&root.join("custody.lock"),0)?;if !lock.is_empty(){return Err(bad())}
 let mut retained=state.len() as u64;let mut previous=format!("ST002-STATE-V1\n0\n{}\n","0".repeat(64));let mut commitments=String::new();
 for seq in 1..=n{
 let name=format!("observation-{seq:020}");let intent=read(&root.join(&name),1280)?;let (bp,nonce,k)=parse_intent(&intent,&previous)?;if k!=seq{return Err(bad())}
 let used=format!("used-{nonce}");let marker=read(&root.join(&used),100)?;let ip=hash("PHOTON16-ST002-INTENT",&intent);
 if marker!=format!("ST003-USED-V1\n{seq}\n{ip}\n")||!expected.insert(used){return Err(bad())}
 expected.insert(name);retained=retained.checked_add(intent.len() as u64+marker.len() as u64).ok_or_else(bad)?;
 commitments.push_str(&format!("{seq} {ip}\n"));previous=format!("ST002-STATE-V1\n{seq}\n{bp}\n");
 }
 if previous!=state{return Err(bad())}
 let pending=root.join("intent.pending");let mut staged=0;let mut pending_pin="-".to_string();
 match fs::symlink_metadata(&pending){Ok(_)=>{let s=read(&pending,1280)?;let (_,nonce,_)=parse_intent(&s,&state)?;if expected.contains(&format!("used-{nonce}")){return Err(bad())}staged=s.len() as u64;pending_pin=hash("PHOTON16-ST002-INTENT",&s);expected.insert("intent.pending".to_string());},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
 let limit=expected.len();let mut seen=0usize;for entry in fs::read_dir(root)?{let e=entry?;seen+=1;if seen>limit{return Err(bad())}let name=e.file_name().into_string().map_err(|_|bad())?;if !expected.remove(&name){return Err(bad())}}
 if !expected.is_empty(){return Err(bad())}
 let state_pin=hash("PHOTON16-ST002-STATE",&state);let inventory_pin=hash("PHOTON16-SA001-INVENTORY",&format!("{state_pin}\n{n}\n{retained}\n{staged}\n{pending_pin}\n{commitments}"));
 Ok(Inventory{retained,staged,records:n,state_pin,inventory_pin})
}
