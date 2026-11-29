#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../checkpoint_history.rs"]mod bounded_resource_history;
#[path="../chained_resource_journal.rs"]mod chained_resource_journal;
#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio}};
use bounded_resource_history::History;
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid checkpoint")}
fn read(p:&Path,limit:u64)->io::Result<String>{let mut s=String::new();fs::File::open(p)?.take(limit+1).read_to_string(&mut s)?;if s.len() as u64>limit{return Err(bad())}Ok(s)}
fn row(root:&Path,i:u64)->io::Result<String>{read(&root.join("records").join(format!("record-{i:020}")),256)}
fn hash(prev:&str,line:&str)->io::Result<String>{let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;let mut w=p.stdin.take().ok_or_else(bad)?;w.write_all(b"PHOTON16-CC001-V1\0")?;w.write_all(prev.as_bytes())?;w.write_all(line.as_bytes())?;drop(w);let o=p.wait_with_output()?;if !o.status.success(){return Err(bad())}let s=String::from_utf8(o.stdout).map_err(|_|bad())?;let h=s.split_whitespace().next().ok_or_else(bad)?;if h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}Ok(h.into())}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()<7{return Err(bad())}let root=Path::new(&a[2]);let _g=custody_lock::CustodyLock::acquire(root)?;
 let archive=&a[3];if archive.is_empty()||archive.len()>128||!archive.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err(bad())}
 let pubkey=Path::new(&a[4]);let checkpoint=Path::new(&a[5]);let end:u64=a[6].parse().map_err(|_|bad())?;
 if a[1]=="sign"&&a.len()==8{
 let h=History::replay(&root.join("records"))?;let (n,head)=chained_resource_journal::verify(&root.join("records"),&root.join("chain"))?;
 if n!=h.records||n!=end{return Err(bad())}
 let payload=format!("PHOTON16-CC006-V1\narchive={archive}\nhead={head}\n{}",h.checkpoint()?);
 signed_resource_checkpoint::sign(checkpoint,Path::new(&a[7]),pubkey,payload.as_bytes())?;
 println!("SIGNED {n} {head} AUTHORITY_HOLD");
 }else if a[1]=="resume"&&a.len()==7{
 let payload=read(&checkpoint.join("checkpoint"),1024)?;
 signed_resource_checkpoint::verify(checkpoint,pubkey,payload.as_bytes())?;
 let mut lines=payload.split_inclusive('\n');
 if lines.next()!=Some("PHOTON16-CC006-V1\n")||lines.next()!=Some(format!("archive={archive}\n").as_str()){return Err(bad())}
 let mut head=lines.next().and_then(|s|s.strip_prefix("head=")).and_then(|s|s.strip_suffix('\n')).ok_or_else(bad)?.to_string();
 if head.len()!=64||!head.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}
 let mut h=History::restore(lines.next().ok_or_else(bad)?)?;if lines.next().is_some()||h.records>end{return Err(bad())}
 let start=h.records;
 // This verifies only the requested suffix, not historical prefix or archive completeness.
 for i in start+1..=end{let line=row(root,i)?;let next=hash(&head,&line)?;let expected=format!("{head} {next}\n");if read(&root.join("chain").join(format!("digest-{i:020}")),130)?!=expected{return Err(bad())}h.apply(&line)?;head=next;}
 println!("RESUMED {} {} {} {} {} AUTHORITY_HOLD",h.records,h.reserved,h.admitted,head,end-start);
 }else{return Err(bad())}Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
