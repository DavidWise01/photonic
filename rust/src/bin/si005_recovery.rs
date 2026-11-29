//! SI-005 recovery signer separation; observation only. .dlw
#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../admission_history.rs"]mod admission_history;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../multiepoch_request_journal.rs"]mod multiepoch_request_journal;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio},collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"evidence denied")}
const ROLES:[&str;3]=["archive","runtime","custody"];
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn unhex(s:&str)->io::Result<Vec<u8>>{if s.len()%2!=0||!s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())} (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|_|bad())).collect()}
fn read(p:&Path,max:u64)->io::Result<Vec<u8>>{if !fs::symlink_metadata(p)?.is_file(){return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(max+1).read_to_end(&mut b)?;if b.len() as u64>max{return Err(bad())}Ok(b)}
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
 if !token(archive)||epoch==0||n==0{return Err(bad())}
 let mut lines=body.lines();let expected=format!("SI004 {archive} {epoch} {n} {head}");if lines.next()!=Some(expected.as_str()){return Err(bad())}
 let mut ids=BTreeSet::new();let mut keys=BTreeSet::new();for role in ROLES{
 let row=lines.next().ok_or_else(bad)?;let p:Vec<_>=row.split(' ').collect();if p.len()!=5||!token(p[0])||p[1]!=role||!ids.insert(p[0])||!keys.insert(p[2]){return Err(bad())}
 let key=unhex(p[2])?;let sig=unhex(p[3])?;let signed=unhex(p[4])?;if signed!=payload(p[0],role,archive,epoch,n,head){return Err(bad())}verify_sig(&key,&sig,&signed)?;
 }if lines.next().is_some()||!body.ends_with('\n'){return Err(bad())}Ok(())
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=7{return Err(bad())}
 let j=multiepoch_request_journal::Journal::open(Path::new(&a[1]))?;let h=j.state();let archive=&a[2];
 let evidence=read(Path::new(&a[3]),8192)?;let body=std::str::from_utf8(&evidence).map_err(|_|bad())?;
 verify(body,archive,h.epoch,h.records,j.head())?;
 let id=&a[4];if !token(id){return Err(bad())}
 let key=read(Path::new(&a[5]),44)?;let sig=read(Path::new(&a[6]),64)?;
 let keyhex=hex(&key);for line in body.lines().skip(1){let p:Vec<_>=line.split(' ').collect();if p[0]==id||p[2]==keyhex{return Err(bad())}}
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
 child.stdin.take().ok_or_else(bad)?.write_all(&evidence)?;let o=child.wait_with_output()?;if !o.status.success(){return Err(bad())}
 let output=std::str::from_utf8(&o.stdout).map_err(|_|bad())?;let digest=output.split_whitespace().next().ok_or_else(bad)?;
 if digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}
 let p=format!("PHOTON16-SI005-V1\nid={id}\narchive={archive}\nepoch={}\nrecords={}\nhead={}\nevidence={digest}\nreserved={}\nactive={}\naction=OBSERVE_ONLY\n",h.epoch,h.records,j.head(),h.reserved,h.active());
 verify_sig(&key,&sig,p.as_bytes())?;
 println!("RECOVERY_CANDIDATE {} {} {} FOUR_DISTINCT_KEYS INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD",h.records,h.reserved,h.active());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
