#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../checkpoint_history.rs"]mod checkpoint_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../transactional_resource_journal.rs"]mod transactional_resource_journal;
#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../witness_adjudication.rs"]mod witness_adjudication;
use std::{fs,io::{self,Read,Write},path::Path};
use witness_adjudication::{Witness,ROLES};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"publication denied")}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=12{return Err(bad())}
 let root=Path::new(&a[1]);let archive=&a[2];let j=transactional_resource_journal::Journal::open(root)?;
 let h=j.state();let n=h.records;let dir=root.join("publications");
 let roster=std::array::from_fn(|i|Witness{id:a[3+i*3].clone(),role:ROLES[i].into(),key:a[4+i*3].clone().into(),envelope:a[5+i*3].clone().into()});
 let mut high=0u64;
 for e in fs::read_dir(&dir)?{let e=e?;let name=e.file_name().into_string().map_err(|_|bad())?;let i=name.strip_prefix("pub-").ok_or_else(bad)?.parse::<u64>().map_err(|_|bad())?;
 if i==0||i>n||name!=format!("pub-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}
 let mut s=String::new();fs::File::open(e.path())?.take(513).read_to_string(&mut s)?;
 let mut tx=String::new();fs::File::open(root.join("transactions").join(format!("tx-{i:020}")))?.take(388).read_to_string(&mut tx)?;
 let (header,line)=tx.split_once('\n').ok_or_else(bad)?;let head=header.get(65..129).ok_or_else(bad)?;let epoch:u64=line.split_whitespace().nth(2).ok_or_else(bad)?.parse().map_err(|_|bad())?;
 if s!=format!("TX004 {archive} {epoch} {i} {head}\n"){return Err(bad())}high=high.max(i);
 }
 if n<=high{return Err(bad())}
 witness_adjudication::adjudicate(&roster,archive,h.epoch,n,j.head())?;
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(dir.join(format!("pub-{n:020}")))?;
 writeln!(f,"TX004 {archive} {} {n} {}",h.epoch,j.head())?;f.sync_all()?;fs::File::open(dir)?.sync_all()?;
 println!("PUBLICATION_CANDIDATE {n} INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
