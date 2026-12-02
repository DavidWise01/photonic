//! IF-006 externally pinned frontier comparison; observation only. .dlw
#[path="../derived_transaction_inventory.rs"] mod inventory;
#[path="../custody_lock.rs"] mod custody_lock;
#[path="if003_auth/mod.rs"] mod auth;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"challenge denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn challenge(c:&str,pin:&str,nonce:&str,start:u64,end:u64)->io::Result<String>{
 let p:Vec<_>=c.split('\n').collect();
 if p.len()!=9||p[0]!="IF001-FINALITY-V1"||!p[2..8].iter().all(|x|digest(x))||!p[8].is_empty()||!digest(pin)||!digest(nonce)||nonce=="0".repeat(64){return Err(bad())}
 let n=num(p[1])?;if n==0||n>1024||(n==1)!=(p[7]=="0".repeat(64))||end.checked_sub(start).filter(|v|*v<=360).is_none(){return Err(bad())}
 Ok(format!("IF003-CHALLENGE-V1\n{n}\n{}\n{}\n{pin}\n{nonce}\n{start}\n{end}\n",inventory::hash("PHOTON16-IF001-FINALITY",c),p[7]))
}
fn valid_tick(start:u64,end:u64,now:u64)->bool{end.checked_sub(start).is_some_and(|v|v<=360)&&start<=now&&now<=end}
fn unhex(s:&str)->io::Result<Vec<u8>>{if s.len()%2!=0||!s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}s.as_bytes().chunks_exact(2).map(|v|u8::from_str_radix(std::str::from_utf8(v).map_err(|_|bad())?,16).map_err(|_|bad())).collect()}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn verify_archive(root:&Path,n:u64,p:&[&str],pins:&[String])->io::Result<()>{
 let raw=read(&root.join(format!("proof-{n}")),16384)?;
 let text=std::str::from_utf8(&raw).map_err(|_|bad())?;let v:Vec<_>=text.split('\n').collect();
 if v.len()!=6||v[0]!="IF005-PROOF-V1"||!v[5].is_empty()||pins.len()!=4{return Err(bad())}
 let cb=unhex(v[1])?;let qb=unhex(v[2])?;let key=unhex(v[3])?;let sig=unhex(v[4])?;
 let c=std::str::from_utf8(&cb).map_err(|_|bad())?;let q=std::str::from_utf8(&qb).map_err(|_|bad())?;
 let f:Vec<_>=c.split('\n').collect();let a:Vec<_>=q.split('\n').collect();
 if f.len()!=9||a.len()!=9||a[0]!="IF003-CHALLENGE-V1"||f[1]!=n.to_string()||f[7]!=p[3]||a[1]!=f[1]||a[2]!=p[2]||a[3]!=p[3]||a[4]!=pins[0]||!a[8].is_empty(){return Err(bad())}
 let start=num(a[6])?;let end=num(a[7])?;let tick=num(p[5])?;
 if !valid_tick(start,end,tick)||challenge(c,&pins[0],a[5],start,end)?!=q||inventory::hash("PHOTON16-IF001-FINALITY",c)!=p[2]||inventory::hash("PHOTON16-IF003-CHALLENGE",q)!=p[4]||inventory::hash("PHOTON16-IF003-SIGNATURE",&hex(&sig))!=p[6]{return Err(bad())}
 if read(&root.join(format!("sequence-issued-{n}")),64)?!=p[4].as_bytes()||read(&root.join(format!("issued-{}",p[4])),4096)?!=qb{return Err(bad())}
 auth::validate_candidate(c,&key,&sig,&pins[0],&pins[1..])?;
 auth::verify_message(&qb,&key,&sig)
}
fn frontier(root:&Path,pins:&[String])->io::Result<(u64,String,u64)>{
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
 verify_archive(root,n,&p,pins)?;previous=p[2].to_string();tick=t;
 }
 // Orphan markers or issued sequences beyond the frontier are handled fail-closed by admission.
 for entry in fs::read_dir(root)?{let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if let Some(n)=name.strip_prefix("proof-"){let n=num(n)?;if n==0||n>count{return Err(bad())}}
 if let Some(pin)=name.strip_prefix("commitment-"){if !digest(pin){return Err(bad())}
 let b=read(&e.path(),4096)?;let s=std::str::from_utf8(&b).map_err(|_|bad())?;let p:Vec<_>=s.split('\n').collect();
 if p.len()!=8||p[2]!=pin{return Err(bad())}let n=num(p[1])?;
 if n==0||n>count||read(&root.join(format!("finality-{n}")),4096)?!=b{return Err(bad())}
 }}
 Ok((count,previous,tick))
}
fn compare(n:u64,p:&str,t:u64,pins:&[String],external:&str,pin:&str)->io::Result<()>{
 if pins.len()!=4||!pins.iter().all(|v|digest(v))||!digest(pin)||!digest(p){return Err(bad())}
 let expected=format!("IF006-FRONTIER-V1\n{n}\n{p}\n{t}\n{}\n{}\n{}\n{}\n",pins[0],pins[1],pins[2],pins[3]);
 if external!=expected||inventory::hash("PHOTON16-IF006-FRONTIER",external)!=pin{return Err(bad())}
 Ok(())
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=8{return Err(bad())}
 let root=fs::canonicalize(&a[1])?;let external=fs::canonicalize(&a[2])?;
 if external.starts_with(&root){return Err(bad())}
 let _lock=custody_lock::CustodyLock::acquire(&root)?;
 let b=read(&external,4096)?;let e=std::str::from_utf8(&b).map_err(|_|bad())?;
 let (n,p,t)=frontier(&root,&a[4..8])?;
 compare(n,&p,t,&a[4..8],e,&a[3])?;
 if read(&external,4096)?!=b{return Err(bad())}
 println!("EXTERNAL_FRONTIER_MATCH {n} {p} {t} EXTERNAL_PIN_TRUST_ASSUMED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod tests{use super::*;#[test]fn external_comparison(){
 let p="a".repeat(64);let keys:Vec<String>=["b","c","d","e"].iter().map(|x|x.repeat(64)).collect();
 let e=format!("IF006-FRONTIER-V1\n2\n{p}\n10\n{}\n{}\n{}\n{}\n",keys[0],keys[1],keys[2],keys[3]);
 let h=inventory::hash("PHOTON16-IF006-FRONTIER",&e);
 assert!(compare(2,&p,10,&keys,&e,&h).is_ok());
 assert!(compare(1,&p,10,&keys,&e,&h).is_err());
 assert!(compare(2,&"f".repeat(64),10,&keys,&e,&h).is_err());
 assert!(compare(2,&p,9,&keys,&e,&h).is_err());
 assert!(compare(2,&p,10,&keys,&e,&"0".repeat(64)).is_err());
}}
