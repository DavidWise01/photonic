//! AM-003 bounded historical-prefix authentication and full current replay. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../portable_sha256.rs"]mod portable_sha256;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio},collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"ancestral evidence denied")}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn read(dir:&Path,i:u64)->io::Result<String>{let p=dir.join(format!("req-{i:020}"));if !fs::symlink_metadata(&p)?.is_file(){return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(453).read_to_string(&mut s)?;if s.len()>452{return Err(bad())}Ok(s)}
fn split(s:&str)->io::Result<(&str,&str,&str)>{let(h,b)=s.split_once('\n').ok_or_else(bad)?;let(id,line)=b.split_once('\n').ok_or_else(bad)?;if !token(id)||line.len()>256{return Err(bad())}Ok((h,id,line))}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=4||!archive_token(&a[2]){return Err(bad())}
 let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;let dir=root.join("requests");let mut n=0u64;
 for e in fs::read_dir(&dir)?{let e=e?;let s=e.file_name().into_string().map_err(|_|bad())?;let i:u64=s.strip_prefix("req-").ok_or_else(bad)?.parse().map_err(|_|bad())?;if i==0||s!=format!("req-{i:020}")||!e.file_type()?.is_file(){return Err(bad())}n=n.checked_add(1).ok_or_else(bad)?;}
 let mut state=admission_history::History::default();let mut head="0".repeat(64);let evidence=String::from_utf8(read_evidence(Path::new(&a[3]),8192)?).map_err(|_|bad())?;let header:Vec<_>=evidence.lines().next().ok_or_else(bad)?.split(' ').collect();if header.len()!=5||header[0]!="SI004"||header[1]!=a[2]{return Err(bad())}let prefix:u64=header[3].parse().map_err(|_|bad())?;if prefix==0||prefix>n{return Err(bad())}let mut witnessed=false;let mut reads=0u128;
 let mut active:[Option<String>;3]=[None,None,None];
 for i in 1..=n{let s=read(&dir,i)?;reads+=1;let(header,id,line)=split(&s)?;let msg=format!("PHOTON16-SI003-V1\0{head}{id}\n{line}");let next=hex(&portable_sha256::sha256(msg.as_bytes()));if header!=format!("{head} {next}"){return Err(bad())}
 let p:Vec<_>=line.split_whitespace().collect();if p.len()!=7{return Err(bad())}let worker:usize=p[4].parse().map_err(|_|bad())?;if worker>=3{return Err(bad())}
 if p[1]=="A"{
 for k in 1..i{let prev=read(&dir,k)?;reads+=1;let(_,old,l)=split(&prev)?;if old==id&&l.split_whitespace().nth(1)==Some("A"){return Err(bad())}}
 let bytes:u64=p[6].parse().map_err(|_|bad())?;let epoch:u64=p[2].parse().map_err(|_|bad())?;let mut key=state.propose(worker as u8,bytes)?;
 if epoch>state.epoch.max(1){if state.active()!=0||Some(epoch)!=state.epoch.checked_add(1){return Err(bad())}key.epoch=epoch;key.allocation=1;key.generation=1;}
 if line!=format!("{i} A {} {} {} {} {bytes}\n",key.epoch,key.allocation,key.worker,key.generation){return Err(bad())}
 active[worker]=Some(id.into());
 }else{if !["C","O","R"].contains(&p[1])||active[worker].as_deref()!=Some(id){return Err(bad())}if p[1]=="R"{active[worker]=None;}}
 state.apply(line)?;head=next;if i==prefix{verify(&evidence,&a[2],state.epoch,i,&head)?;witnessed=true;}
 }
 if !witnessed{return Err(bad())}println!("PREFIX_VALID {prefix} CURRENT {n} {} {} {head} READS {reads} INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD",state.epoch,state.reserved);Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
const ROLES:[&str;3]=["archive","runtime","custody"];
fn archive_token(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn unhex(s:&str)->io::Result<Vec<u8>>{if s.len()%2!=0||!s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())} (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|_|bad())).collect()}
fn read_evidence(p:&Path,max:u64)->io::Result<Vec<u8>>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(max+1).read_to_end(&mut b)?;if b.len() as u64>max{return Err(bad())}Ok(b)}
fn payload(id:&str,role:&str,archive:&str,epoch:u64,n:u64,head:&str)->Vec<u8>{format!("PHOTON16-SI004-V1\nid={id}\nrole={role}\narchive={archive}\nepoch={epoch}\nrecords={n}\nhead={head}\n").into_bytes()}
fn verify_sig(key:&[u8],sig:&[u8],p:&[u8])->io::Result<()>{
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64{return Err(bad())}
 // Anonymous Linux memfd files expose immutable snapshots to the verifier through /proc.
 use std::os::fd::{FromRawFd,AsRawFd};
 extern "C"{fn memfd_create(name:*const std::os::raw::c_char,flags:u32)->i32;}
 fn mem(b:&[u8])->io::Result<fs::File>{let fd=unsafe{memfd_create(b"si004\0".as_ptr().cast(),1)};if fd<0{return Err(io::Error::last_os_error())}let mut f=unsafe{fs::File::from_raw_fd(fd)};f.write_all(b)?;Ok(f)}
 let k=mem(key)?;let s=mem(sig)?;let m=mem(p)?;let loc=|f:&fs::File|format!("/proc/{}/fd/{}",std::process::id(),f.as_raw_fd());
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey",&loc(&k),"-rawin","-in",&loc(&m),"-sigfile",&loc(&s)]).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
 if !o.success(){return Err(bad())}Ok(())
}
fn verify(body:&str,archive:&str,epoch:u64,n:u64,head:&str)->io::Result<()>{
 if !archive_token(archive)||epoch==0||n==0{return Err(bad())}
 let mut lines=body.lines();let expected=format!("SI004 {archive} {epoch} {n} {head}");if lines.next()!=Some(expected.as_str()){return Err(bad())}
 let mut ids=BTreeSet::new();let mut keys=BTreeSet::new();for role in ROLES{
 let row=lines.next().ok_or_else(bad)?;let p:Vec<_>=row.split(' ').collect();if p.len()!=5||!archive_token(p[0])||p[1]!=role||!ids.insert(p[0])||!keys.insert(p[2]){return Err(bad())}
 let key=unhex(p[2])?;let sig=unhex(p[3])?;let signed=unhex(p[4])?;if signed!=payload(p[0],role,archive,epoch,n,head){return Err(bad())}verify_sig(&key,&sig,&signed)?;
 }if lines.next().is_some()||!body.ends_with('\n'){return Err(bad())}Ok(())
}
