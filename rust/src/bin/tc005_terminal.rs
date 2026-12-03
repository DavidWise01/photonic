//! TC-005 post-consumption and recipient acknowledgment observation; no output replay. .dlw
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
fn frontier(root:&Path)->io::Result<String>{
 let mut entries=BTreeMap::new();
 for e in fs::read_dir(root)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}
 if !name.starts_with("reservation-")&&!name.starts_with("signature-"){return Err(bad())}
 if entries.len()>=6144{return Err(bad())}
 let bytes=read(&e.path(),8192)?;entries.insert(name.to_string(),hex(&sha::sha256(&bytes)));
 }
 let mut body=String::from("DF006-SIGNER-FRONTIER-V1\n");for (n,h) in entries{body.push_str(&format!("{n} {h}\n"));}
 Ok(hex(&sha::sha256(body.as_bytes())))
}
fn sign(c:&[u8],i:usize,private:&Path)->io::Result<Vec<u8>>{
 use std::os::unix::fs::DirBuilderExt;
 let d=std::env::temp_dir().join(format!("photon16-df006-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&d)?;
 let result=(||{let m=d.join("msg");let s=d.join("sig");let mut msg=format!("PHOTON16-DF002-SIGNATURE-V1\nF{}\n",i+1).into_bytes();msg.extend_from_slice(c);
 fs::OpenOptions::new().create_new(true).write(true).open(&m)?.write_all(&msg)?;
 if !Command::new("/usr/bin/openssl").args(["pkeyutl","-sign","-inkey"]).arg(private).args(["-rawin","-in"]).arg(m).arg("-out").arg(&s).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success(){return Err(bad())}
 read(&s,64)})();
 let cleanup=fs::remove_dir_all(&d);let bytes=result?;cleanup?;Ok(bytes)
}
fn ack_verify(msg:&[u8],key:&[u8],sig:&[u8],pin:&str)->io::Result<()>{
 if key.len()!=44||key[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||sig.len()!=64||hex(&sha::sha256(key))!=pin{return Err(bad())}
 use std::os::unix::fs::DirBuilderExt;
 let d=std::env::temp_dir().join(format!("photon16-df007-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&d)?;
 let result=(||{let k=d.join("key");let s=d.join("sig");let m=d.join("msg");
 for (p,b) in [(&k,key),(&s,sig),(&m,msg)]{fs::OpenOptions::new().create_new(true).write(true).open(p)?.write_all(b)?;}
 if !Command::new("/usr/bin/openssl").args(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey"]).arg(k).args(["-rawin","-in"]).arg(m).arg("-sigfile").arg(s).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success(){return Err(bad())}Ok(())})();
 let cleanup=fs::remove_dir_all(&d);result?;cleanup
}
fn acknowledgment(c:&[u8],i:usize,pin:&str,sig:&[u8],next:&str)->String{
 format!("PHOTON16-DF007-ACK-V1\nF{}\n{pin}\n{}\n{}\n{next}\n",i+1,hex(&sha::sha256(c)),hex(&sha::sha256(sig)))
}
fn consumption_frontier(cr:&Path,sr:&Path,pins:&[String],ack_pin:&str,keys:&[Vec<u8>],addition:Option<(&str,&[u8])>)->io::Result<(usize,String)>{
 let mut entries=BTreeMap::new();
 for e in fs::read_dir(cr)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}
 let id=name.strip_prefix("consumed-").ok_or_else(bad)?;if !digest(id)||entries.len()>=3072{return Err(bad())}
 let bytes=read(&e.path(),16384)?;let text=std::str::from_utf8(&bytes).map_err(|_|bad())?;let v:Vec<_>=text.split('\n').collect();
 if v.len()!=8||v[0]!="TC001-CONSUMED-V1"||v[1]!=id||!v[7].is_empty(){return Err(bad())}
 let c=unhex(v[2])?;let sig=unhex(v[3])?;let msg=unhex(v[4])?;let ak=unhex(v[5])?;let asig=unhex(v[6])?;
 let p=parse(std::str::from_utf8(&c).map_err(|_|bad())?)?;
 let m:Vec<_>=std::str::from_utf8(&msg).map_err(|_|bad())?.split('\n').collect();
 if m.len()!=7||m[0]!="PHOTON16-DF007-ACK-V1"||!digest(m[5])||!m[6].is_empty(){return Err(bad())}
 let i=match m[1]{"F1"=>0,"F2"=>1,"F3"=>2,_=>return Err(bad())};
 let logical=format!("PHOTON16-TC001-LOGICAL-V1\n{}\n{}\n{}\n",pins[i],p[1],p[2]);
 if hex(&sha::sha256(logical.as_bytes()))!=id||acknowledgment(&c,i,&pins[i],&sig,m[5]).as_bytes()!=msg{return Err(bad())}
 verify(&c,i,&keys[i],&sig,&pins[i])?;ack_verify(&msg,&ak,&asig,ack_pin)?;
 let reservation=format!("DF005-RESERVATION-V1\nF{}\n{}\n{}\n",i+1,pins[i],hex(&c));
 if read(&sr.join(format!("reservation-{}-{}-{}",pins[i],p[1],p[2])),8192)?!=reservation.as_bytes()||read(&sr.join(format!("signature-{}-{}-{}",pins[i],p[1],p[2])),64)?!=sig{return Err(bad())}
 entries.insert(id.to_string(),hex(&sha::sha256(&bytes)));
 }
 if let Some((id,bytes))=addition{if entries.len()>=3072||entries.insert(id.to_string(),hex(&sha::sha256(bytes))).is_some(){return Err(bad())}}
 let n=entries.len();let mut body=format!("TC002-CONSUMPTION-FRONTIER-V1\n{n}\n{}\n{}\n{}\n{ack_pin}\n",pins[0],pins[1],pins[2]);
 for (id,h) in entries{body.push_str(&format!("{id} {h}\n"));}
 Ok((n,hex(&sha::sha256(body.as_bytes()))))
}
fn inventory_hash(entries:&BTreeMap<String,String>,pins:&[String],ack:&str)->String{
 let mut body=format!("TC002-CONSUMPTION-FRONTIER-V1\n{}\n{}\n{}\n{}\n{ack}\n",entries.len(),pins[0],pins[1],pins[2]);
 for (id,h) in entries{body.push_str(&format!("{id} {h}\n"));}hex(&sha::sha256(body.as_bytes()))
}
fn replay(ar:&Path,cr:&Path,pins:&[String],ack:&str)->io::Result<(usize,String)>{
 let mut records=BTreeMap::new();
 for e in fs::read_dir(ar)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;if name=="custody.lock"{continue}
 let id=name.strip_prefix("advance-").ok_or_else(bad)?;if !digest(id)||records.len()>=3072{return Err(bad())}
 let b=read(&e.path(),8192)?;let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="TC004-ADVANCE-V1"||!v[4].is_empty(){return Err(bad())}
 let msg=unhex(v[1])?;let key=unhex(v[2])?;let sig=unhex(v[3])?;ack_verify(&msg,&key,&sig,ack)?;
 let t:Vec<_>=std::str::from_utf8(&msg).map_err(|_|bad())?.split('\n').collect();
 if t.len()!=8||t[0]!="PHOTON16-TC003-ADVANCE-V1"||t[5]!=id||!t[7].is_empty()||![t[1],t[2],t[6]].iter().all(|x|digest(x)){return Err(bad())}
 let n:usize=t[3].parse().map_err(|_|bad())?;if n>=3072||t[3]!=n.to_string()||t[4]!=(n+1).to_string(){return Err(bad())}
 if records.insert(n,(t[1].to_string(),t[2].to_string(),id.to_string(),t[6].to_string())).is_some(){eprintln!("COMPETING_SUCCESSORS_HOLD");return Err(bad())}
 }
 let mut entries=BTreeMap::new();for (n,(old,new,id,h)) in records{
 if n!=entries.len()||old!=inventory_hash(&entries,pins,ack){eprintln!("MISSING_ADVANCEMENT_ANCESTRY_HOLD");return Err(bad())}
 let bytes=read(&cr.join(format!("consumed-{id}")),16384).map_err(|e|{eprintln!("INTERRUPTED_OR_MISSING_CONSUMPTION_HOLD");e})?;
 if hex(&sha::sha256(&bytes))!=h||entries.insert(id,h).is_some()||new!=inventory_hash(&entries,pins,ack){return Err(bad())}
 }Ok((entries.len(),inventory_hash(&entries,pins,ack)))
}
fn retain(root:&Path,name:&str,bytes:&[u8])->io::Result<()>{
 let path=root.join(name);
 match fs::OpenOptions::new().create_new(true).write(true).open(&path){
 Ok(mut f)=>{f.write_all(bytes)?;f.sync_all()?;fs::File::open(root)?.sync_all()?;},
 Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{if read(&path,8192)?!=bytes{return Err(bad())}},
 Err(e)=>return Err(e)}
 if read(&path,8192)?!=bytes{return Err(bad())}Ok(())
}
fn run()->io::Result<()>{
 // sr cr ar terminal current_pin F1pin F2pin F3pin ack_pin recipient_pin F1der F2der F3der id mode proofkey proofsig
 let a:Vec<_>=std::env::args().collect();if a.len()!=18{return Err(bad())}
 let pins=&a[6..9];let ack=&a[9];let recipient=&a[10];let id=&a[14];
 if !a[5..11].iter().all(|p|digest(p))||a[6..11].iter().collect::<BTreeSet<_>>().len()!=5||!digest(id){return Err(bad())}
 let roots:Vec<_>=a[1..5].iter().map(fs::canonicalize).collect::<io::Result<_>>()?;
 for i in 0..4{for j in i+1..4{if roots[i].starts_with(&roots[j])||roots[j].starts_with(&roots[i]){return Err(bad())}}}
 let sr=&roots[0];let cr=&roots[1];let ar=&roots[2];let tr=&roots[3];
 let _s=custody_lock::CustodyLock::acquire(sr)?;let _c=custody_lock::CustodyLock::acquire(cr)?;let _a=custody_lock::CustodyLock::acquire(ar)?;let _t=custody_lock::CustodyLock::acquire(tr)?;
 let keys:Vec<Vec<u8>>=a[11..14].iter().map(|p|read(Path::new(p),44)).collect::<io::Result<_>>()?;
 for (i,k) in keys.iter().enumerate(){if k.len()!=44||hex(&sha::sha256(k))!=pins[i]{return Err(bad())}}
 let (n,h)=consumption_frontier(cr,sr,pins,ack,&keys,None)?;
 if h!=a[5]||replay(ar,cr,pins,ack)?!=(n,h.clone()){return Err(bad())}
 let receipt=read(&cr.join(format!("consumed-{id}")),16384)?;
 let proof=read(&ar.join(format!("advance-{id}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&proof).map_err(|_|bad())?.split('\n').collect();
 let msg=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&msg).map_err(|_|bad())?.split('\n').collect();
 let post=format!("PHOTON16-TC005-POST-V1\n{id}\n{}\n{}\n{}\n",t[2],hex(&sha::sha256(&receipt)),hex(&sha::sha256(&proof)));
 let postname=format!("post-{id}");let deliveryname=format!("delivery-{id}");
 let mode=a[15].as_str();
 if mode=="propose-post"{print!("{post}");return Ok(())}
 if mode=="retain-post"{
 let k=read(Path::new(&a[16]),44)?;let s=read(Path::new(&a[17]),64)?;ack_verify(post.as_bytes(),&k,&s,ack)?;
 let record=format!("TC005-POST-V1\n{}\n{}\n{}\n",hex(post.as_bytes()),hex(&k),hex(&s));
 retain(tr,&postname,record.as_bytes())?;println!("POST_CONSUMPTION_ACKNOWLEDGED DELIVERY_UNCONFIRMED AUTHORITY_HOLD");return Ok(())}
 let b=read(&tr.join(&postname),8192)?;let p:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if p.len()!=5||p[0]!="TC005-POST-V1"||!p[4].is_empty()||unhex(p[1])?!=post.as_bytes(){return Err(bad())}
 ack_verify(post.as_bytes(),&unhex(p[2])?,&unhex(p[3])?,ack)?;
 let rv:Vec<_>=std::str::from_utf8(&receipt).map_err(|_|bad())?.split('\n').collect();
 let delivery=format!("PHOTON16-TC005-DELIVERY-V1\n{id}\n{}\n{}\n",hex(&sha::sha256(&b)),hex(&sha::sha256(&unhex(rv[3])?)));
 if mode=="propose-delivery"{print!("{delivery}");return Ok(())}
 if mode=="retain-delivery"{let k=read(Path::new(&a[16]),44)?;let s=read(Path::new(&a[17]),64)?;ack_verify(delivery.as_bytes(),&k,&s,recipient)?;
 let record=format!("TC005-DELIVERY-V1\n{}\n{}\n{}\n",hex(delivery.as_bytes()),hex(&k),hex(&s));retain(tr,&deliveryname,record.as_bytes())?;}
 else if mode!="audit"{return Err(bad())}
 match fs::symlink_metadata(tr.join(&deliveryname)){
 Err(e) if e.kind()==io::ErrorKind::NotFound=>println!("POST_CONSUMPTION_ACKNOWLEDGED DELIVERY_UNCONFIRMED AUTHORITY_HOLD"),
 Err(e)=>return Err(e),
 Ok(_)=>{let b=read(&tr.join(deliveryname),8192)?;let p:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if p.len()!=5||p[0]!="TC005-DELIVERY-V1"||!p[4].is_empty()||unhex(p[1])?!=delivery.as_bytes(){return Err(bad())}
 ack_verify(delivery.as_bytes(),&unhex(p[2])?,&unhex(p[3])?,recipient)?;
 println!("RECIPIENT_SIGNED_DELIVERY_CLAIM AUTHORITY_HOLD");}}
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
