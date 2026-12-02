//! IF-004 append-only sequence highwater and commitment consumption; cooperative custody only. .dlw
#[path="../derived_transaction_inventory.rs"] mod inventory;
#[path="../custody_lock.rs"] mod custody_lock;
#[path="if003_auth/mod.rs"] mod auth;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"challenge denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn save(root:&Path,name:&str,b:&[u8])->io::Result<()>{let mut f=fs::OpenOptions::new().write(true).create_new(true).open(root.join(name))?;f.write_all(b)?;f.sync_all()?;fs::File::open(root)?.sync_all()}
fn challenge(c:&str,pin:&str,nonce:&str,start:u64,end:u64)->io::Result<String>{
 let p:Vec<_>=c.split('\n').collect();
 if p.len()!=9||p[0]!="IF001-FINALITY-V1"||!p[2..8].iter().all(|x|digest(x))||!p[8].is_empty()||!digest(pin)||!digest(nonce)||nonce=="0".repeat(64){return Err(bad())}
 let n=num(p[1])?;if n==0||n>1024||(n==1)!=(p[7]=="0".repeat(64))||end.checked_sub(start).filter(|v|*v<=360).is_none(){return Err(bad())}
 Ok(format!("IF003-CHALLENGE-V1\n{n}\n{}\n{}\n{pin}\n{nonce}\n{start}\n{end}\n",inventory::hash("PHOTON16-IF001-FINALITY",c),p[7]))
}
fn valid_tick(start:u64,end:u64,now:u64)->bool{end.checked_sub(start).is_some_and(|v|v<=360)&&start<=now&&now<=end}
fn absent(p:&Path)->io::Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(false),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e)}}
fn frontier(root:&Path)->io::Result<(u64,String,u64)>{
 let mut previous="0".repeat(64);let mut tick=0;
 let mut count=0u64;
 for entry in fs::read_dir(root)?{
 let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name.starts_with("finality-"){let n=num(name.trim_start_matches("finality-"))?;if n==0||n>1024||name!=format!("finality-{n}"){return Err(bad())}count+=1;}
 if count>1024{return Err(bad())}
 }
 for n in 1..=count{
 let b=read(&root.join(format!("finality-{n}")),4096)?;
 let s=std::str::from_utf8(&b).map_err(|_|bad())?;let p:Vec<_>=s.split('\n').collect();
 if p.len()!=8||p[0]!="IF004-FINALITY-V1"||p[1]!=n.to_string()||!digest(p[2])||p[3]!=previous||!digest(p[4])||!digest(p[6])||!p[7].is_empty(){return Err(bad())}
 let t=num(p[5])?;if t<tick{return Err(bad())}
 let marker=read(&root.join(format!("commitment-{}",p[2])),4096)?;
 if marker!=b{return Err(bad())}
 let used=read(&root.join(format!("used-{}",p[4])),4096)?;
 if used!=format!("IF003-CONSUMED-V1\n{}\n{t}\n{}\n",p[4],p[6]).as_bytes(){return Err(bad())}
 previous=p[2].to_string();tick=t;
 }
 // Orphan markers or issued sequences beyond the frontier are handled fail-closed by admission.
 for entry in fs::read_dir(root)?{let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if let Some(pin)=name.strip_prefix("commitment-"){if !digest(pin){return Err(bad())}
 let b=read(&e.path(),4096)?;let s=std::str::from_utf8(&b).map_err(|_|bad())?;let p:Vec<_>=s.split('\n').collect();
 if p.len()!=8||p[2]!=pin{return Err(bad())}let n=num(p[1])?;
 if n==0||n>count||read(&root.join(format!("finality-{n}")),4096)?!=b{return Err(bad())}
 }}
 Ok((count,previous,tick))
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()<9{return Err(bad())}
 let root=Path::new(&a[2]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 let bytes=read(Path::new(&a[3]),4096)?;let c=std::str::from_utf8(&bytes).map_err(|_|bad())?;
 let start=num(&a[6])?;let end=num(&a[7])?;let now=num(&a[8])?;
 if !valid_tick(start,end,now){return Err(bad())}
 let ch=challenge(c,&a[4],&a[5],start,end)?;
 let fields:Vec<_>=c.split('\n').collect();let n=num(fields[1])?;
 let commitment=inventory::hash("PHOTON16-IF001-FINALITY",c);
 let (last,previous,last_tick)=frontier(root)?;
 if last.checked_add(1)!=Some(n)||fields[7]!=previous||now<last_tick||start<last_tick{return Err(bad())}
 let cm=format!("commitment-{commitment}");let seq=format!("finality-{n}");
 if !absent(&root.join(&cm))?||!absent(&root.join(&seq))?{return Err(bad())}
 let slot=format!("sequence-issued-{n}");
 let id=inventory::hash("PHOTON16-IF003-CHALLENGE",&ch);
 let issued=format!("issued-{id}");let used=format!("used-{id}");
 match a[1].as_str(){
 "issue" if a.len()==9&&now==start=>{save(root,&slot,id.as_bytes())?;save(root,&issued,ch.as_bytes())?;println!("{ch}CHALLENGE {id} AUTHORITY_HOLD");}
 "consume" if a.len()==14=>{
 if read(&root.join(&slot),64)?!=id.as_bytes()||!absent(&root.join(&used))?||read(&root.join(&issued),4096)?!=ch.as_bytes(){return Err(bad())}
 let k=read(Path::new(&a[9]),44)?;let s=read(Path::new(&a[10]),64)?;
 // Verify exact challenge bytes, not a reusable IF-001-only signature.
 auth::validate_candidate(c,&k,&s,&a[4],&a[11..14])?;
 auth::verify_message(ch.as_bytes(),&k,&s)?;
 let proof=inventory::hash("PHOTON16-IF003-SIGNATURE",&s.iter().map(|b|format!("{b:02x}")).collect::<String>());
 let record=format!("IF004-FINALITY-V1\n{n}\n{commitment}\n{previous}\n{id}\n{now}\n{proof}\n");
 save(root,&cm,record.as_bytes())?;
 save(root,&used,format!("IF003-CONSUMED-V1\n{id}\n{now}\n{proof}\n").as_bytes())?;
 save(root,&seq,record.as_bytes())?;
 println!("CHALLENGE_CONSUMED {id} CALLER_CLOCK_ASSUMED AUTHORITY_HOLD");
 }
 _=>return Err(bad())
 }Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod tests{use super::*;#[test]fn tick_edges(){assert!(valid_tick(1,361,1));assert!(valid_tick(1,361,361));assert!(!valid_tick(1,361,362));assert!(!valid_tick(1,362,2));assert!(!valid_tick(2,1,2));}}
