//! PB-007 six-directory observational restoration model and witness evidence probe. .dlw
#[path="../derived_transaction_inventory.rs"] mod inventory;
use std::{fs,io::{self,Read},path::{Path,PathBuf}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"evidence denied")}
fn read(p:&Path)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>4096{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(4097).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn inspect(d:&[PathBuf],n:u64)->io::Result<()>{
 if d.len()!=6||n==0||n>1024{return Err(bad())}
 for i in 0..6{for j in i+1..6{if d[i].starts_with(&d[j])||d[j].starts_with(&d[i]){return Err(bad())}}}
 let r=read(&d[5].join(format!("publication-reserved-{n:020}")))?;
 let p:Vec<_>=r.split('\n').collect();
 if p.len()!=11||p[0]!="PB001-PUBLICATION-V1"||p[2]!=n.to_string()||!p[3..10].iter().all(|x|digest(x))||!p[10].is_empty(){return Err(bad())}
 let pp=inventory::hash("PHOTON16-PB001-PUBLICATION",&r);
 if read(&d[5].join(format!("publication-consumed-{n:020}")))?!=format!("PB003-CONSUMED-V1\n{n}\n{pp}\n"){return Err(bad())}
 if read(&d[5].join(format!("publication-acknowledged-{n:020}")))?!=format!("PB004-ACK-V1\n{n}\n{pp}\n{}\n",p[7])||read(&d[5].join("publication-highwater"))?!=format!("PB004-HIGHWATER-V1\n{n}\n{pp}\n{}\n",p[7]){return Err(bad())}
 let cp=read(&d[1].join(format!("checkpoint-{n:020}")))?;
 let obs=read(&d[0].join(format!("observation-{n:020}")))?;
 if inventory::hash("PHOTON16-SC001-CHECKPOINT",&cp)!=p[7]||inventory::hash("PHOTON16-ST002-INTENT",&obs)!=p[6]{return Err(bad())}
 let c:Vec<_>=cp.split('\n').collect();
 if c.len()!=7||c[0]!="SC001-CHECKPOINT-V1"||c[2]!=n.to_string()||!digest(c[1])||!digest(c[3])||!digest(c[4])||!c[6].is_empty(){return Err(bad())}
 if inventory::hash("PHOTON16-ST002-STATE",&read(&d[0].join("state"))?)!=c[3]||read(&d[1].join("highwater"))?!=format!("SC005-HIGHWATER-V1\n{n}\n{}\n",p[7]){return Err(bad())}
 let mut keys=Vec::new();let mut labels=Vec::new();
 for i in 0..3{
 let h=read(&d[i+2].join("highwater"))?;
 let w:Vec<_>=h.split('\n').collect();
 if w.len()!=8||w[0]!="WC003-HIGHWATER-V1"||w[1]!=format!("W{}",i+1)||w[2].is_empty()||!digest(w[3])||w[4]!=n.to_string()||w[5]!=p[7]||w[6]!=p[8]||!w[7].is_empty()||keys.contains(&w[3].to_string())||labels.contains(&w[2].to_string()){return Err(bad())}
 if read(&d[i+2].join(format!("accepted-{n:020}")))?!=h{return Err(bad())}
 keys.push(w[3].to_string());labels.push(w[2].to_string());
 }
 Ok(())
}
fn main(){let a:Vec<_>=std::env::args().collect();if a.len()!=8{eprintln!("usage: pb007_probe OBS LOCAL W1 W2 W3 EXT SEQUENCE");std::process::exit(2)}
 let r=(||{let d=a[1..7].iter().map(fs::canonicalize).collect::<io::Result<Vec<_>>>()?;inspect(&d,a[7].parse().map_err(|_|bad())?)})();
 match r{Ok(())=>println!("SIX_DIRECTORY_MATCH_CANDIDATE SIGNATURES_UNVERIFIED SNAPSHOT_UNVERIFIED AUTHORITY_HOLD"),Err(e)=>{eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
}
#[cfg(test)]mod tests{#[test]fn restoration_model(){let mut counts=[0;2];for _ in 0..8{for mask in 0u8..64{counts[usize::from(mask&32!=0)]+=1;}}assert_eq!(counts,[256,256]);}}
