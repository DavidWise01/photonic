//! DF-003 persistent authenticated conflict evidence; no consensus authority. .dlw
#[path="../portable_sha256.rs"]mod sha;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio},collections::BTreeSet};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"certificate denied")}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn read(p:&Path,cap:u64)->io::Result<Vec<u8>>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut b=Vec::new();fs::File::open(p)?.take(cap+1).read_to_end(&mut b)?;if b.len() as u64!=m.len(){return Err(bad())}Ok(b)}
fn parse(s:&str)->io::Result<Vec<&str>>{let p:Vec<_>=s.split('\n').collect();if p.len()!=6||p[0]!="DF002-CERTIFICATE-V1"||!digest(p[1])||!digest(p[3])||!digest(p[4])||!p[5].is_empty(){return Err(bad())}let n:u64=p[2].parse().map_err(|_|bad())?;if n==0||n>1024||p[2]!=n.to_string(){return Err(bad())}Ok(p)}
fn verify(c:&[u8],i:usize,key:&[u8],sig:&[u8],pin:&str)->io::Result<()>{
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||hex(&sha::sha256(key))!=pin{return Err(bad())}
 use std::os::unix::fs::DirBuilderExt;
 let d=std::env::temp_dir().join(format!("photon16-df002-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&d)?;
 let result=(||{let k=d.join("key");let s=d.join("sig");let m=d.join("msg");let mut msg=format!("PHOTON16-DF002-SIGNATURE-V1\nF{}\n",i+1).into_bytes();msg.extend_from_slice(c);
 for (p,b) in [(&k,key),(&s,sig),(&m,msg.as_slice())]{fs::OpenOptions::new().create_new(true).write(true).open(p)?.write_all(b)?;}
 if !Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(k).args(["-rawin","-in"]).arg(m).arg("-sigfile").arg(s).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success(){return Err(bad())}Ok(())})();
 let cleanup=fs::remove_dir_all(&d);result?;cleanup
}
fn mask(root:&Path,c:&[u8],pins:&[String],archive:&mut String)->io::Result<u8>{
 let mut m=0;for i in 0..3{let k=root.join(format!("F{}.der",i+1));let s=root.join(format!("F{}.sig",i+1));let exists=|p:&Path|->io::Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}};
 match(exists(&k)?,exists(&s)?){(false,false)=>{},(true,true)=>{let kb=read(&k,44)?;let sb=read(&s,64)?;verify(c,i,&kb,&sb,&pins[i])?;archive.push_str(&format!("F{} {} {}\n",i+1,hex(&kb),hex(&sb)));m|=1<<i},_=>return Err(bad())}}
 Ok(m)
}
fn classify(a:u8,b:u8)->(&'static str,u8){let overlap=a&b;let q=a.count_ones()>=2;let r=b.count_ones()>=2;(if q&&r{"COMPETING_QUORUMS"}else if overlap!=0{"EQUIVOCATION"}else if q||r{"SINGLE_QUORUM_CANDIDATE"}else{"INSUFFICIENT_QUORUM"},overlap)}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=9{return Err(bad())}
 let pins=&a[5..8];if !pins.iter().all(|p|digest(p))||pins.iter().collect::<BTreeSet<_>>().len()!=3{return Err(bad())}
 let ca=read(Path::new(&a[1]),4096)?;let cb=read(Path::new(&a[3]),4096)?;
 let pa=parse(std::str::from_utf8(&ca).map_err(|_|bad())?)?;let pb=parse(std::str::from_utf8(&cb).map_err(|_|bad())?)?;
 if pa[1..3]!=pb[1..3]||pa[3..5]==pb[3..5]{return Err(bad())}
 let mut ea=String::new();let mut eb=String::new();
 let x=mask(Path::new(&a[2]),&ca,pins,&mut ea)?;let y=mask(Path::new(&a[4]),&cb,pins,&mut eb)?;
 let root=Path::new(&a[8]);let _lock=custody_lock::CustodyLock::acquire(root)?;
 if x&y!=0{
 let mut branches=[format!("{}\n{}",hex(&ca),ea),format!("{}\n{}",hex(&cb),eb)];branches.sort();
 let body=format!("DF003-EVIDENCE-V1\n{}\n{}\n{}\n{}\n{}",pins[0],pins[1],pins[2],branches[0],branches[1]);
 let id=hex(&sha::sha256(format!("PHOTON16-DF003-EVIDENCE\0{body}").as_bytes()));
 let path=root.join(format!("conflict-{id}"));
 match fs::OpenOptions::new().create_new(true).write(true).open(&path){
 Ok(mut f)=>{f.write_all(body.as_bytes())?;f.sync_all()?;fs::File::open(root)?.sync_all()?;},
 Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{if read(&path,32768)?!=body.as_bytes(){return Err(bad())}},
 Err(e)=>return Err(e)
 }
 println!("RETAINED_CONFLICT {id} QUARANTINE_HOLD");
 }
 let (status,overlap)=classify(x,y);println!("{status} A={x:03b} B={y:03b} EQUIVOCATION_MASK={overlap:03b} CALLER_PINS_ASSUMED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod tests{use super::*;#[test]fn overlap(){for a in 0..8{for b in 0..8{assert_eq!(classify(a,b).1,a&b);}}assert_eq!(classify(3,6),("COMPETING_QUORUMS",2));assert_eq!(classify(1,1),("EQUIVOCATION",1));}}
