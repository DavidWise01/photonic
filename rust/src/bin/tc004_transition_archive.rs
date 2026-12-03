//! TC-004 persistent signed transition archive; no recovery authority. .dlw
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
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=23{return Err(bad())}
 let pins=&a[9..12];if !digest(&a[12])||pins.contains(&a[12]){return Err(bad())}if !pins.iter().all(|p|digest(p))||pins.iter().collect::<BTreeSet<_>>().len()!=3||!digest(&a[8]){return Err(bad())}
 let qr=fs::canonicalize(&a[1])?;let sr=fs::canonicalize(&a[2])?;
 if qr.starts_with(&sr)||sr.starts_with(&qr){return Err(bad())}
 let cr=fs::canonicalize(&a[15])?;
 if cr.starts_with(&qr)||qr.starts_with(&cr)||cr.starts_with(&sr)||sr.starts_with(&cr){return Err(bad())}
 let ar=fs::canonicalize(&a[22])?;
 for root in [&qr,&sr,&cr]{if ar.starts_with(root)||root.starts_with(&ar){return Err(bad())}}
 let _q=custody_lock::CustodyLock::acquire(&qr)?;let _s=custody_lock::CustodyLock::acquire(&sr)?;let _c=custody_lock::CustodyLock::acquire(&cr)?;let _a=custody_lock::CustodyLock::acquire(&ar)?;
 if !digest(&a[16]){return Err(bad())}
 let keys:Vec<Vec<u8>>=a[17..20].iter().map(|p|read(Path::new(p),44)).collect::<io::Result<_>>()?;
 for (i,k) in keys.iter().enumerate(){if k.len()!=44||k[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]||hex(&sha::sha256(k))!=pins[i]{return Err(bad())}}
 let (old_n,old)=consumption_frontier(&cr,&sr,pins,&a[12],&keys,None)?;
 if old!=a[16]{return Err(bad())}
 if replay(&ar,&cr,pins,&a[12])? != (old_n,old.clone()){eprintln!("MISSING_ADVANCEMENT_EVIDENCE_HOLD");return Err(bad())}
 if a[7]=="audit"{println!("RECONCILED_TRANSITIONS {old_n} {old} AUTHORITY_HOLD");return Ok(())}
 let c=read(Path::new(&a[3]),4096)?;let p=parse(std::str::from_utf8(&c).map_err(|_|bad())?)?;
 let i=match a[4].as_str(){"F1"=>0,"F2"=>1,"F3"=>2,_=>return Err(bad())};
 let n:u64=p[2].parse().map_err(|_|bad())?;
 if index(&qr,pins)?.contains_key(&(p[1].to_string(),n))||frontier(&sr)?!=a[8]{return Err(bad())}
 let logical=format!("PHOTON16-TC001-LOGICAL-V1\n{}\n{}\n{}\n",pins[i],p[1],p[2]);
 let id=hex(&sha::sha256(logical.as_bytes()));
 let consumed=cr.join(format!("consumed-{id}"));
 match fs::symlink_metadata(&consumed){Ok(_)=>return Err(bad()),Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
 let key=read(Path::new(&a[6]),44)?;if key.len()!=44||hex(&sha::sha256(&key))!=pins[i]{return Err(bad())}
 if a[7]=="release"||a[7]=="propose"{
 let path=sr.join(format!("signature-{}-{}-{}",pins[i],p[1],p[2]));
 let record=format!("DF005-RESERVATION-V1\nF{}\n{}\n{}\n",i+1,pins[i],hex(&c));
 if read(&sr.join(format!("reservation-{}-{}-{}",pins[i],p[1],p[2])),8192)?!=record.as_bytes(){return Err(bad())}
 let sig=read(&path,64)?;verify(&c,i,&key,&sig,&pins[i])?;
 let next=frontier(&sr)?;
 let msg=acknowledgment(&c,i,&pins[i],&sig,&next);
 let ak=read(Path::new(&a[13]),44)?;let asig=read(Path::new(&a[14]),64)?;
 ack_verify(msg.as_bytes(),&ak,&asig,&a[12])?;
 let mut count=0usize;for entry in fs::read_dir(&cr)?{let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;if name=="custody.lock"{continue}if !name.strip_prefix("consumed-").is_some_and(digest){return Err(bad())}count+=1;if count>=3072{return Err(bad())}}
 let record=format!("TC001-CONSUMED-V1\n{id}\n{}\n{}\n{}\n{}\n{}\n",hex(&c),hex(&sig),hex(msg.as_bytes()),hex(&ak),hex(&asig));
 let (new_n,new)=consumption_frontier(&cr,&sr,pins,&a[12],&keys,Some((&id,record.as_bytes())))?;
 if new_n!=old_n+1{return Err(bad())}
 let transition=format!("PHOTON16-TC003-ADVANCE-V1\n{old}\n{new}\n{old_n}\n{new_n}\n{id}\n{}\n",hex(&sha::sha256(record.as_bytes())));
 if a[7]=="propose"{print!("{transition}");println!("PROPOSAL_ONLY AUTHORITY_HOLD");return Ok(())}
 let anchor=read(Path::new(&a[20]),44)?;let anchor_sig=read(Path::new(&a[21]),64)?;
 ack_verify(transition.as_bytes(),&anchor,&anchor_sig,&a[12])?;
 let proof=format!("TC004-ADVANCE-V1\n{}\n{}\n{}\n",hex(transition.as_bytes()),hex(&anchor),hex(&anchor_sig));
 let proof_path=ar.join(format!("advance-{id}"));
 let mut pf=fs::OpenOptions::new().create_new(true).write(true).open(&proof_path)?;
 pf.write_all(proof.as_bytes())?;pf.sync_all()?;fs::File::open(&ar)?.sync_all()?;
 if read(&proof_path,8192)?!=proof.as_bytes(){return Err(bad())}
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&consumed)?;
 f.write_all(record.as_bytes())?;f.sync_all()?;fs::File::open(&cr)?.sync_all()?;
 if read(&consumed,16384)?!=record.as_bytes(){return Err(bad())}

 let (actual_n,actual)=consumption_frontier(&cr,&sr,pins,&a[12],&keys,None)?;
 if actual_n!=new_n||actual!=new||replay(&ar,&cr,pins,&a[12])? != (new_n,new.clone()){return Err(bad())}
 let mut out=io::stdout().lock();writeln!(out,"SIGNATURE_HEX {}\nACKNOWLEDGED_FRONTIER {next}\nCONSUMED {id}\nSUCCESSOR_CONSUMPTION_FRONTIER {new}\nCALLER_PINS_ASSUMED AUTHORITY_HOLD",hex(&sig))?;out.flush()?;return Ok(())
 }
 if a[7]!="prepare"{return Err(bad())}
 reserve(&sr,&c,i,&pins[i])?;
 let path=sr.join(format!("signature-{}-{}-{}",pins[i],p[1],p[2]));
 let sig=match fs::symlink_metadata(&path){
 Ok(_)=>read(&path,64)?,
 Err(e) if e.kind()==io::ErrorKind::NotFound=>{let sig=sign(&c,i,Path::new(&a[5]))?;verify(&c,i,&key,&sig,&pins[i])?;
 if fs::read_dir(&sr)?.count()>=6145{return Err(bad())}
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&path)?;f.write_all(&sig)?;f.sync_all()?;fs::File::open(&sr)?.sync_all()?;sig},
 Err(e)=>return Err(e)};
 verify(&c,i,&key,&sig,&pins[i])?;fs::File::open(&path)?.sync_all()?;fs::File::open(&sr)?.sync_all()?;
 let next=frontier(&sr)?;
 print!("{}",acknowledgment(&c,i,&pins[i],&sig,&next));println!("PREPARED_SIGNATURE_WITHHELD AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
