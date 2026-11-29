//! Read-only recovery candidate; no reclamation. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../checkpoint_history.rs"]mod checkpoint_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../transactional_resource_journal.rs"]mod transactional_resource_journal;
#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../witness_adjudication.rs"]mod witness_adjudication;
use std::{fs,io::{self,Read},path::Path};
use witness_adjudication::{Witness,ROLES};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"recovery evidence denied")}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=14{return Err(bad())}
 let root=Path::new(&a[1]);let archive=&a[2];let j=transactional_resource_journal::Journal::open(root)?;let h=j.state();let n=h.records;
 let roster=std::array::from_fn(|i|Witness{id:a[5+i*3].clone(),role:ROLES[i].into(),key:a[6+i*3].clone().into(),envelope:a[7+i*3].clone().into()});
 witness_adjudication::adjudicate(&roster,archive,h.epoch,n,j.head())?;
 let dir=root.join("publications");let mut high=0;
 for e in fs::read_dir(dir)?{let e=e?;let name=e.file_name().into_string().map_err(|_|bad())?;let i:u64=name.strip_prefix("pub-").ok_or_else(bad)?.parse().map_err(|_|bad())?;
 if i==0||i>n||name!=format!("pub-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}
 let mut s=String::new();fs::File::open(e.path())?.take(513).read_to_string(&mut s)?;
 let mut tx=String::new();fs::File::open(root.join("transactions").join(format!("tx-{i:020}")))?.take(388).read_to_string(&mut tx)?;
 let (header,line)=tx.split_once('\n').ok_or_else(bad)?;let head=header.get(65..129).ok_or_else(bad)?;let epoch:u64=line.split_whitespace().nth(2).ok_or_else(bad)?.parse().map_err(|_|bad())?;
 if s!=format!("TX004 {archive} {epoch} {i} {head}\n"){return Err(bad())}high=high.max(i);
 }
 if high!=n||!h.conserved(){return Err(bad())}
 let payload=format!("PHOTON16-TX005-V1\narchive={archive}\nepoch={}\nrecords={n}\nhead={}\nreserved={}\nactive={}\naction=OBSERVE_ONLY\n",h.epoch,j.head(),h.reserved,h.active());
 signed_resource_checkpoint::verify(Path::new(&a[4]),Path::new(&a[3]),payload.as_bytes())?;
 println!("RECOVERY_CANDIDATE {n} {} {} INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD",h.reserved,h.active());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
