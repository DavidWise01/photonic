//! CE-004 pinned historical receipt reuse, never current-state authorization. .dlw
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read},path::Path,collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"pinned reuse denied")}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn read(p:&Path,cap:u64)->io::Result<String>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64>cap{return Err(bad())}Ok(s)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=5||!digest(&a[3])||!token(&a[4]){return Err(bad())}
 let data=read(Path::new(&a[2]),1048576)?;if hex(&portable_sha256::sha256(data.as_bytes()))!=a[3]||!data.ends_with('\n'){return Err(bad())}
 let mut head="0".repeat(64);let mut ids=BTreeSet::new();let mut seq=0u64;let mut found=None;
 for row in data.split_inclusive('\n'){let f:Vec<_>=row.trim_end_matches('\n').split(' ').collect();if f.len()!=4||!token(f[1])||!digest(f[2])||!digest(f[3]){return Err(bad())}let i:u64=f[0].parse().map_err(|_|bad())?;if i<=seq||!ids.insert(f[1])||f[0]!=i.to_string(){return Err(bad())}
 let next=hex(&portable_sha256::sha256(format!("PHOTON16-CE003-V1\0{head}{i} {} {}\n",f[1],f[2]).as_bytes()));if next!=f[3]{return Err(bad())}if f[1]==a[4]{found=Some((i,f[2]));}seq=i;head=next;}
 let Some((i,expected))=found else{println!("NOT_IN_PINNED_INDEX AUTHORITY_HOLD");return Ok(())};
 let record=read(&Path::new(&a[1]).join("requests").join(format!("req-{i:020}")),452)?;let(h,body)=record.split_once('\n').ok_or_else(bad)?;let(prev,claimed)=h.split_once(' ').ok_or_else(bad)?;let(id,line)=body.split_once('\n').ok_or_else(bad)?;let p:Vec<_>=line.split_whitespace().collect();if !digest(prev)||claimed!=expected||id!=a[4]||p.len()!=7||p[0]!=i.to_string()||p[1]!="A"||hex(&portable_sha256::sha256(format!("PHOTON16-SI003-V1\0{prev}{body}").as_bytes()))!=expected{return Err(bad())}
 println!("HISTORICAL_FOUND {id} {} {} {} {} {i} {expected}",p[2],p[3],p[4],p[5]);println!("PIN {} ARCHIVE_READS 1 CURRENT_STATE_UNVERIFIED AUTHORITY_HOLD",a[3]);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
