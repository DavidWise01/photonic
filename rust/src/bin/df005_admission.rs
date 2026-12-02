//! DF-005 persistent signing reservation and unified candidate observation. .dlw
#[path="../portable_sha256.rs"]mod sha;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{fs,io::{self,Read,Write},path::Path,process::{Command,Stdio},collections::{BTreeSet,BTreeMap}};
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
fn unhex(s:&str)->io::Result<Vec<u8>>{if s.len()%2!=0||!s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}s.as_bytes().chunks_exact(2).map(|v|u8::from_str_radix(std::str::from_utf8(v).map_err(|_|bad())?,16).map_err(|_|bad())).collect()}
fn branch<'a>(lines:&mut std::iter::Peekable<std::str::Lines<'a>>,pins:&[String])->io::Result<(String,u8)>{
 let c=unhex(lines.next().ok_or_else(bad)?)?;let text=String::from_utf8(c).map_err(|_|bad())?;parse(&text)?;
 let mut m=0u8;let mut last=0usize;
 while let Some(line)=lines.peek(){if !line.starts_with('F'){break}
 let p:Vec<_>=lines.next().ok_or_else(bad)?.split(' ').collect();if p.len()!=3{return Err(bad())}
 let i=match p[0]{"F1"=>1,"F2"=>2,"F3"=>3,_=>return Err(bad())};if i<=last{return Err(bad())}last=i;
 verify(text.as_bytes(),i-1,&unhex(p[1])?,&unhex(p[2])?,&pins[i-1])?;m|=1<<(i-1);
 }Ok((text,m))
}
fn archive(body:&str,pins:&[String])->io::Result<((String,u64),u8)>{
 if !body.ends_with('\n'){return Err(bad())}
 let mut l=body.lines().peekable();if l.next()!=Some("DF003-EVIDENCE-V1"){return Err(bad())}
 for pin in pins{if l.next()!=Some(pin.as_str()){return Err(bad())}}
 let (a,x)=branch(&mut l,pins)?;if l.next()!=Some(""){return Err(bad())}let (b,y)=branch(&mut l,pins)?;
 if l.next().is_some()||a>=b||x&y==0{return Err(bad())}
 let p=parse(&a)?;let q=parse(&b)?;
 if p[1..3]!=q[1..3]||p[3..5]==q[3..5]{return Err(bad())}
 Ok(((p[1].to_string(),p[2].parse().map_err(|_|bad())?),x&y))
}
fn index(root:&Path,pins:&[String])->io::Result<BTreeMap<(String,u64),u8>>{
 let mut out=BTreeMap::new();let mut count=0usize;
 for entry in fs::read_dir(root)?{let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}let id=name.strip_prefix("conflict-").ok_or_else(bad)?;if !digest(id){return Err(bad())}
 count+=1;if count>1024{return Err(bad())}
 let b=read(&e.path(),32768)?;let body=std::str::from_utf8(&b).map_err(|_|bad())?;
 if hex(&sha::sha256(format!("PHOTON16-DF003-EVIDENCE\0{body}").as_bytes()))!=id{return Err(bad())}
 let (k,m)=archive(body,pins)?;*out.entry(k).or_insert(0)|=m;
 }Ok(out)
}
fn intersection(n:u32,q:u32,f:u32)->bool{q<=n&&n>0&&q.saturating_mul(2)>n.saturating_add(f)}
fn reserve(root:&Path,c:&[u8],i:usize,pin:&str)->io::Result<()>{
 let p=parse(std::str::from_utf8(c).map_err(|_|bad())?)?;
 let name=format!("reservation-{}-{}-{}",pin,p[1],p[2]);
 let record=format!("DF005-RESERVATION-V1\nF{}\n{pin}\n{}\n",i+1,hex(c));
 let path=root.join(name);
 match fs::OpenOptions::new().write(true).create_new(true).open(&path){
 Ok(mut f)=>{f.write_all(record.as_bytes())?;f.sync_all()?;fs::File::open(root)?.sync_all()?;},
 Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{if read(&path,8192)?!=record.as_bytes(){return Err(bad())}fs::File::open(&path)?.sync_all()?;fs::File::open(root)?.sync_all()?;},
 Err(e)=>return Err(e)
 }Ok(())
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();
 if a.len()!=10{return Err(bad())}
 let pins=&a[7..10];if !pins.iter().all(|v|digest(v))||pins.iter().collect::<BTreeSet<_>>().len()!=3{return Err(bad())}
 let qr=fs::canonicalize(&a[2])?;let sr=fs::canonicalize(&a[3])?;
 if qr.starts_with(&sr)||sr.starts_with(&qr){return Err(bad())}
 let _q=custody_lock::CustodyLock::acquire(&qr)?;
 let c=read(Path::new(&a[4]),4096)?;let p=parse(std::str::from_utf8(&c).map_err(|_|bad())?)?;
 let n:u64=p[2].parse().map_err(|_|bad())?;
 if index(&qr,pins)?.contains_key(&(p[1].to_string(),n)){return Err(bad())}
 let _s=custody_lock::CustodyLock::acquire(&sr)?;
 match a[1].as_str(){
 "reserve"=>{let i=match a[5].as_str(){"F1"=>0,"F2"=>1,"F3"=>2,_=>return Err(bad())};if a[6]!="-" {return Err(bad())}
 reserve(&sr,&c,i,&pins[i])?;
 println!("RESERVATION_RETAINED F{} SIGNING_NOT_PERFORMED AUTHORITY_HOLD",i+1);}
 "inspect"=>{if a[6]!="-" {return Err(bad())}let evidence=Path::new(&a[5]);
 for i in 0..3{let k=read(&evidence.join(format!("F{}.der",i+1)),44)?;let s=read(&evidence.join(format!("F{}.sig",i+1)),64)?;verify(&c,i,&k,&s,&pins[i])?;
 let record=format!("DF005-RESERVATION-V1\nF{}\n{}\n{}\n",i+1,pins[i],hex(&c));
 if read(&sr.join(format!("reservation-{}-{}-{}",pins[i],p[1],p[2])),8192)?!=record.as_bytes(){return Err(bad())}}
 println!("UNANIMOUS_RESERVED_CANDIDATE CALLER_PINS_ASSUMED AUTHORITY_HOLD");}
 _=>return Err(bad())
 }Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod tests{use super::*;#[test]fn bounds(){assert!(!intersection(3,2,1));assert!(intersection(3,3,1));}}
