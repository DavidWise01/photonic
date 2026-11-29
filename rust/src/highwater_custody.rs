//! CC-004 separately supplied signed anchor; custody independence remains unverified. .dlw
use std::{fs,io::{self,Read},path::Path};
use crate::{bounded_resource_history::History,chained_resource_journal,signed_resource_checkpoint};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid highwater")}
#[derive(Debug,PartialEq,Eq)]pub enum Decision{Regression,Divergence,Consistent,ExtensionCandidate}
pub fn compare(root:&Path,anchor:&Path,key:&Path,archive:&str,epoch:u64,count:u64,head:&str)->io::Result<Decision>{
 let payload=signed_resource_checkpoint::payload(archive,epoch,count,head)?;
 signed_resource_checkpoint::verify(anchor,key,&payload)?;
 let h=History::replay(&root.join("records"))?;
 let (n,tip)=chained_resource_journal::verify(&root.join("records"),&root.join("chain"))?;
 if n!=h.records{return Err(bad())}
 if n<count||h.epoch<epoch{return Ok(Decision::Regression)}
 let mut row=String::new();fs::File::open(root.join("chain").join(format!("digest-{count:020}")))?.take(131).read_to_string(&mut row)?;
 if row.get(65..129)!=Some(head){return Ok(Decision::Divergence)}
 let mut record=String::new();fs::File::open(root.join("records").join(format!("record-{count:020}")))?.take(257).read_to_string(&mut record)?;
 let prefix_epoch=record.split_whitespace().nth(2).and_then(|x|x.parse::<u64>().ok()).ok_or_else(bad)?;
 if prefix_epoch!=epoch{return Ok(Decision::Divergence)}
 if n==count {if tip==head&&h.epoch==epoch{Ok(Decision::Consistent)}else{Ok(Decision::Divergence)}}else{Ok(Decision::ExtensionCandidate)}
}
