//! AM-005 observation-only SI001 -> SI003 admission-prefix equivalence. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../request_identity_journal.rs"]mod request_identity_journal;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"migration evidence denied")}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn record(root:&Path,i:u64)->io::Result<String>{let p=root.join("requests").join(format!("req-{i:020}"));if !fs::symlink_metadata(&p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(453).read_to_string(&mut s)?;if s.len()>452{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=3{return Err(bad())}
 let old=Path::new(&a[1]);let new=Path::new(&a[2]);if old.canonicalize()?==new.canonicalize()?{return Err(bad())}
 let x=request_identity_journal::Journal::open(old)?;let y=multiepoch_request_journal::Journal::open(new)?;
 let n=x.state().records;if n==0||n>y.state().records{return Err(bad())}
 let mut prefix="0".repeat(64);
 for i in 1..=n{let a=record(old,i)?;let b=record(new,i)?;let (_,ab)=a.split_once('\n').ok_or_else(bad)?;let (bh,bb)=b.split_once('\n').ok_or_else(bad)?;if ab!=bb{return Err(bad())}prefix=bh.split_once(' ').ok_or_else(bad)?.1.into();}
 let receipt=format!("PHOTON16-AM005-V1\nsource_domain=SI001\nsource_records={n}\nsource_head={}\ntarget_domain=SI003\ntarget_prefix={prefix}\ntarget_records={}\ntarget_head={}\naction=OBSERVE_ONLY\n",x.head(),y.state().records,y.head());
 let digest=hex(&portable_sha256::sha256(receipt.as_bytes()));print!("{receipt}bridge_sha256={digest}\nAUTHORITY_HOLD\n");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
