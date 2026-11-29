//! PS-004 experimental reset gate. Trusted directory and exclusive caller required. .dlw
use std::{fs,io::{self,Write},path::Path};
use crate::{bounded_resource_history::History,persistent_identity::Session};
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
/// Append-only highwater markers are local evidence, not rollback-proof custody.
pub fn claim(root:&Path)->io::Result<Session>{
 let h=History::replay(&root.join("records"))?;
 if h.active()!=0||h.reserved!=0||!h.conserved(){return Err(bad("unresolved reservations"))}
 let claims=root.join("claims");let markers=root.join("highwater");
 let mut high=0u64;
 for e in fs::read_dir(&markers)?{let e=e?;let n=e.file_name().into_string().map_err(|_|bad("name"))?;let v=n.strip_prefix("reset-").ok_or_else(||bad("marker name"))?.parse::<u64>().map_err(|_|bad("marker number"))?;if v==0||n!=format!("reset-{v:020}")||!e.file_type()?.is_file(){return Err(bad("marker identity"))}let mut b=String::new();use std::io::Read;fs::File::open(e.path())?.take(128).read_to_string(&mut b)?;if b!=format!("PS-004 {v}\n"){return Err(bad("marker content"))}if !claims.join(format!("epoch-{v:020}")).is_file(){return Err(bad("missing epoch claim"))}high=high.max(v);}
 if h.epoch>high{return Err(bad("journal exceeds recorded reset highwater"))}
 let s=Session::claim(&claims)?;
 if s.epoch()<=high{return Err(bad("epoch rollback"))}
 let mut f=fs::OpenOptions::new().write(true).create_new(true).open(markers.join(format!("reset-{:020}",s.epoch())))?;
 writeln!(f,"PS-004 {}",s.epoch())?;f.sync_all()?;fs::File::open(&markers)?.sync_all()?;Ok(s)
}
