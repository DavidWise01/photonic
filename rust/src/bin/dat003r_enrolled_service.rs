//! TC-007 signed monotonic terminal succession; observation only. .dlw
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
fn signed_record(b:&[u8],tag:&str,msg:&str,pin:&str)->io::Result<()>{
 let v:Vec<_>=std::str::from_utf8(b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!=tag||!v[4].is_empty()||unhex(v[1])?!=msg.as_bytes(){return Err(bad())}
 ack_verify(msg.as_bytes(),&unhex(v[2])?,&unhex(v[3])?,pin)
}
fn optional(root:&Path,name:&str)->io::Result<Option<Vec<u8>>>{
 let p=root.join(name);match fs::symlink_metadata(&p){Ok(_)=>Ok(Some(read(&p,8192)?)),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e)}
}
fn terminal(sr:&Path,cr:&Path,ar:&Path,tr:&Path,pins:&[String],ack:&str,recipient:&str,keys:&[Vec<u8>])->io::Result<([usize;3],String,String)>{
 let (n,h)=consumption_frontier(cr,sr,pins,ack,keys,None)?;
 if replay(ar,cr,pins,ack)?!=(n,h.clone()){return Err(bad())}
 let mut records=BTreeMap::new();let mut expected=BTreeSet::new();let mut counts=[0usize;3];
 for e in fs::read_dir(cr)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;if name=="custody.lock"{continue}
 let id=name.strip_prefix("consumed-").ok_or_else(bad)?;if !digest(id){return Err(bad())}
 let c=read(&e.path(),16384)?;let p=read(&ar.join(format!("advance-{id}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&p).map_err(|_|bad())?.split('\n').collect();
 let msg=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&msg).map_err(|_|bad())?.split('\n').collect();
 let ch=hex(&sha::sha256(&c));let ph=hex(&sha::sha256(&p));
 let post=format!("PHOTON16-TC005-POST-V1\n{id}\n{}\n{ch}\n{ph}\n",t[2]);
 let pn=format!("post-{id}");let dn=format!("delivery-{id}");
 let pb=optional(tr,&pn)?;let db=optional(tr,&dn)?;
 let (ah,dh,state)=match (pb,db){
 (None,None)=>("-".to_string(),"-".to_string(),0),
 (None,Some(_))=>return Err(bad()),
 (Some(b),d)=>{signed_record(&b,"TC005-POST-V1",&post,ack)?;expected.insert(pn);
 let ah=hex(&sha::sha256(&b));
 match d{None=>(ah,"-".to_string(),1),Some(bd)=>{
 let rv:Vec<_>=std::str::from_utf8(&c).map_err(|_|bad())?.split('\n').collect();
 let delivery=format!("PHOTON16-TC005-DELIVERY-V1\n{id}\n{ah}\n{}\n",hex(&sha::sha256(&unhex(rv[3])?)));
 signed_record(&bd,"TC005-DELIVERY-V1",&delivery,recipient)?;expected.insert(dn);
 (ah,hex(&sha::sha256(&bd)),2)}}}
 };
 counts[state]+=1;records.insert(id.to_string(),format!("{ch} {ph} {ah} {dh}"));
 }
 let mut seen=0usize;for e in fs::read_dir(tr)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;if name=="custody.lock"{continue}
 seen+=1;if seen>6144||!expected.remove(name){return Err(bad())}}
 if !expected.is_empty()||records.len()!=n{return Err(bad())}
 let mut body=format!("TC006-TERMINAL-FRONTIER-V1\n{n}\n{h}\n{}\n{}\n{}\n{ack}\n{recipient}\n",pins[0],pins[1],pins[2]);
 for (id,row) in records{body.push_str(&format!("{id} {row}\n"));}
 Ok((counts,hex(&sha::sha256(body.as_bytes())),body))
}
fn snapshot(body:&str,pins:&[String],ack:&str,recipient:&str)->io::Result<BTreeMap<String,[String;4]>>{
 let mut l=body.split('\n');if l.next()!=Some("TC006-TERMINAL-FRONTIER-V1"){return Err(bad())}
 let ns=l.next().ok_or_else(bad)?;let n:usize=ns.parse().map_err(|_|bad())?;
 if n>3072||ns!=n.to_string()||!l.next().is_some_and(digest){return Err(bad())}
 for p in pins.iter().map(String::as_str).chain([ack,recipient]){if l.next()!=Some(p){return Err(bad())}}
 let mut rows=BTreeMap::new();let mut prev=String::new();
 for _ in 0..n{let v:Vec<_>=l.next().ok_or_else(bad)?.split(' ').collect();
 if v.len()!=5||!v[..3].iter().all(|p|digest(p))||v[0]<=prev.as_str()||!v[3..].iter().all(|p|*p=="-"||digest(p))||v[3]=="-"&&v[4]!="-"{return Err(bad())}
 prev=v[0].to_string();rows.insert(prev.clone(),[v[1].into(),v[2].into(),v[3].into(),v[4].into()]);}
 if l.next()!=Some("")||l.next().is_some(){return Err(bad())}Ok(rows)
}
fn monotonic(old:&BTreeMap<String,[String;4]>,new:&BTreeMap<String,[String;4]>)->bool{
 old.iter().all(|(id,a)|new.get(id).is_some_and(|b|a.iter().zip(b).all(|(x,y)|x=="-"||x==y)))
}
fn hash(b:&[u8])->String{hex(&sha::sha256(b))}
fn registry(root:&Path,genesis:&str,pins:&[String],ack:&str,recipient:&str,pin:&str)->io::Result<(usize,String,String)>{
 let mut n=0;for e in fs::read_dir(root)?{let e=e?;if e.file_name()=="custody.lock"{continue}n+=1;if n>1024{return Err(bad())}}
 let mut head=genesis.to_string();let mut prev="0".repeat(64);
 for seq in 1..=n{
 let b=read(&root.join(format!("succession-{seq}")),4400000)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=9||v[0]!="ITA001-REGISTRY-V1"||v[1]!=seq.to_string()||v[2]!=prev||!v[8].is_empty(){return Err(bad())}
 let old=unhex(v[3])?;let new=unhex(v[4])?;let m=unhex(v[5])?;let k=unhex(v[6])?;let sig=unhex(v[7])?;
 let h=hash(&new);if hash(&old)!=head||h==head{return Err(bad())}
 let o=snapshot(std::str::from_utf8(&old).map_err(|_|bad())?,pins,ack,recipient)?;
 let x=snapshot(std::str::from_utf8(&new).map_err(|_|bad())?,pins,ack,recipient)?;
 if !monotonic(&o,&x)||m!=format!("PHOTON16-TC007-SUCCESSION-V1\n{head}\n{h}\n{}\n{}\n",o.len(),x.len()).as_bytes(){return Err(bad())}
 ack_verify(&m,&k,&sig,pin)?;head=h;prev=hash(&b);
 }Ok((n,head,prev))
}
fn certificate(genesis:&str,n:usize,head:&str,record:&str,previous:&str,ids:&str)->String{
 format!("PHOTON16-DTC001-CERTIFICATE-V1\n{genesis}\n{n}\n{head}\n{record}\n{previous}\n{ids}\n")
}
fn witness_mask(message:&[u8],body:&str,pins:&[String])->io::Result<u8>{
 let mut mask=0u8;let mut last=0usize;
 if !body.ends_with('\n'){return Err(bad())}
 for line in body.lines(){
 let v:Vec<_>=line.split(' ').collect();if v.len()!=3{return Err(bad())}
 let i=match v[0]{"E1"=>1,"E2"=>2,"E3"=>3,_=>return Err(bad())};
 if i<=last{return Err(bad())}last=i;
 let mut m=format!("PHOTON16-DTC001-WITNESS-V1\nE{i}\n").into_bytes();m.extend_from_slice(message);
 ack_verify(&m,&unhex(v[1])?,&unhex(v[2])?,&pins[i-1])?;mask|=1<<(i-1);
 }Ok(mask)
}
fn classify(mask:u8)->&'static str{match mask.count_ones(){3=>"UNANIMOUS_CANDIDATE",2=>"OBSERVATIONAL_QUORUM",_=>"INSUFFICIENT"}}
fn parse_certificate(b:&[u8])->io::Result<(&str,usize)>{
 let v:Vec<_>=std::str::from_utf8(b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=8||v[0]!="PHOTON16-DTC001-CERTIFICATE-V1"||!v[7].is_empty()||![v[1],v[3],v[4],v[5],v[6]].iter().all(|x|digest(x)){return Err(bad())}
 let n:usize=v[2].parse().map_err(|_|bad())?;if n==0||n>1024||v[2]!=n.to_string(){return Err(bad())}Ok((v[1],n))
}
fn authenticated(c:&[u8],k:&[u8],sig:&[u8],i:usize,pin:&str)->io::Result<()>{
 parse_certificate(c)?;
 let mut m=format!("PHOTON16-DTC001-WITNESS-V1\nE{i}\n").into_bytes();m.extend_from_slice(c);ack_verify(&m,k,sig,pin)
}
fn retained(c:&[u8],k:&[u8],sig:&[u8])->String{format!("DTC002-RESERVATION-V1\n{}\n{}\n{}\n",hex(c),hex(k),hex(sig))}
fn decode(b:&[u8])->io::Result<(Vec<u8>,Vec<u8>,Vec<u8>)>{
 let v:Vec<_>=std::str::from_utf8(b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="DTC002-RESERVATION-V1"||!v[4].is_empty(){return Err(bad())}Ok((unhex(v[1])?,unhex(v[2])?,unhex(v[3])?))
}
fn persist(root:&Path,name:&str,b:&[u8])->io::Result<()>{
 let p=root.join(name);let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&p)?;
 f.write_all(b)?;f.sync_all()?;fs::File::open(root)?.sync_all()?;if read(&p,8192)?!=b{return Err(bad())}Ok(())
}
fn checked_reservation(b:&[u8],i:usize,pin:&str,ids:&str)->io::Result<(String,usize,Vec<u8>)>{
 let (c,k,sig)=decode(b)?;authenticated(&c,&k,&sig,i,pin)?;
 if retained(&c,&k,&sig).as_bytes()!=b{return Err(bad())}
 let (g,n)=parse_certificate(&c)?;
 if std::str::from_utf8(&c).map_err(|_|bad())?.lines().nth(6)!=Some(ids){return Err(bad())}
 Ok((g.to_string(),n,c))
}
fn quarantine(root:&Path,pins:&[String])->io::Result<(BTreeMap<(String,usize),u8>,String,BTreeMap<String,String>)>{
 let ids=hash(pins.join("\n").as_bytes());let mut q=BTreeMap::new();let mut inventory=BTreeMap::new();let mut reservations=BTreeMap::new();let mut conflicts=Vec::new();
 for entry in fs::read_dir(root)?{
 let e=entry?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}if inventory.len()>=6144{return Err(bad())}
 let b=read(&e.path(),8192)?;let h=hash(&b);inventory.insert(name.to_string(),h.clone());
 if name.starts_with("reservation-"){
 let fields:Vec<_>=name.split('-').collect();if fields.len()!=4{return Err(bad())}
 let i=pins[6..9].iter().position(|p|p==fields[1]).ok_or_else(bad)?+1;
 let (g,n,c)=checked_reservation(&b,i,&pins[5+i],&ids)?;
 if name!=format!("reservation-{}-{g}-{n}",pins[5+i]){return Err(bad())}
 reservations.insert(name.to_string(),hash(&c));
 }else if name==format!("conflict-{h}"){conflicts.push(b)}else{return Err(bad())}
 }
 for b in conflicts{
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=8||v[0]!="DTC002-EQUIVOCATION-V1"||!v[7].is_empty()||v[5]>=v[6]{return Err(bad())}
 let i=match v[1]{"E1"=>1,"E2"=>2,"E3"=>3,_=>return Err(bad())};
 let pin=&pins[5+i];if v[2]!=pin{return Err(bad())}
 let (g,n,a)=checked_reservation(&unhex(v[5])?,i,pin,&ids)?;
 let (g2,n2,b)=checked_reservation(&unhex(v[6])?,i,pin,&ids)?;
 if g!=g2||n!=n2||a==b||g!=v[3]||n.to_string()!=v[4]{return Err(bad())}
 let original=reservations.get(&format!("reservation-{pin}-{g}-{n}")).ok_or_else(bad)?;
 if original!=&hash(&a)&&original!=&hash(&b){return Err(bad())}
 *q.entry((g,n)).or_insert(0u8)|=1<<(i-1);
 }
 let mut body=format!("PHOTON16-DTC003-INVENTORY-V1\n{ids}\n{}\n",inventory.len());
 for (name,h) in inventory{body.push_str(&format!("{name} {h}\n"));}
 Ok((q,hash(body.as_bytes()),reservations))
}
fn sign_witness(c:&[u8],i:usize,key:&Path)->io::Result<Vec<u8>>{
 use std::os::unix::fs::DirBuilderExt;
 let d=std::env::temp_dir().join(format!("photon16-dtc005-{}",std::process::id()));
 fs::DirBuilder::new().mode(0o700).create(&d)?;
 let result=(||{let m=d.join("message");let out=d.join("signature");
 let mut b=format!("PHOTON16-DTC001-WITNESS-V1\nE{i}\n").into_bytes();b.extend_from_slice(c);
 fs::OpenOptions::new().create_new(true).write(true).open(&m)?.write_all(&b)?;
 if !Command::new("/usr/bin/openssl").args(["pkeyutl","-sign","-rawin","-inkey"]).arg(key).arg("-in").arg(&m).arg("-out").arg(&out).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success(){return Err(bad())}
 read(&out,64)})();
 let cleanup=fs::remove_dir_all(&d);let sig=result?;cleanup?;Ok(sig)
}
fn reserve_before_sign(root:&Path,name:&str,body:&[u8])->io::Result<()>{
 match fs::symlink_metadata(root.join(name)){
 Ok(_)=>{if read(&root.join(name),8192)?!=body{return Err(bad())}},
 Err(e) if e.kind()==io::ErrorKind::NotFound=>persist(root,name,body)?,
 Err(e)=>return Err(e)
 }Ok(())
}
fn reconstruct_certificate(c:&[u8],pins:&[String],store:&Path,original:&BTreeMap<String,String>,q:&BTreeMap<(String,usize),u8>)->io::Result<String>{
 let (g,n)=parse_certificate(c)?;if q.get(&(g.to_string(),n)).copied().unwrap_or(0)!=0{return Err(bad())}
 let mut body=format!("DTC007-RETAINED-V1\n{}\n",hex(c));
 for i in 1..=3{
 let pin=&pins[5+i];let suffix=format!("{pin}-{g}-{n}");let rn=format!("reservation-{suffix}");
 let rb=read(&store.join(&rn),8192)?;let expected=format!("DTC005-PRESIGN-V1\nE{i}\n{pin}\n{}\n",hex(c));
 if rb!=expected.as_bytes()||original.get(&rn)!=Some(&hash(c)){return Err(bad())}
 let sig=read(&store.join(format!("signature-{suffix}")),64)?;
 // The original authenticated DTC002 evidence supplies the public key via its retained record.
 body.push_str(&format!("E{i} {} {}\n",hex(&rb),hex(&sig)));
 }Ok(body)
}
fn verify_retained(body:&str,c:&[u8],pins:&[String],evidence:&Path,store:&Path,original:&BTreeMap<String,String>,q:&BTreeMap<(String,usize),u8>)->io::Result<()>{
 if body!=reconstruct_certificate(c,pins,store,original,q)?{return Err(bad())}
 let (g,n)=parse_certificate(c)?;
 for i in 1..=3{
 let pin=&pins[5+i];let suffix=format!("{pin}-{g}-{n}");
 let b=read(&evidence.join(format!("reservation-{suffix}")),8192)?;
 let (oc,k,sig)=decode(&b)?;
 if oc!=c||sig!=read(&store.join(format!("signature-{suffix}")),64)?{return Err(bad())}
 authenticated(c,&k,&sig,i,pin)?;
 }Ok(())
}
fn signing_inventory(store:&Path,genesis:&str,n:usize,pins:&[String])->io::Result<String>{
 let mut records=BTreeMap::new();
 for e in fs::read_dir(store)?{let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}if records.len()>=6144{return Err(bad())}
 let v:Vec<_>=name.split('-').collect();
 if v.len()!=4||!["reservation","signature"].contains(&v[0])||!pins[6..9].iter().any(|p|p==v[1])||v[2]!=genesis{return Err(bad())}
 let seq:usize=v[3].parse().map_err(|_|bad())?;
 if seq==0||seq>n||v[3]!=seq.to_string(){return Err(bad())}
 let b=read(&e.path(),if v[0]=="signature"{64}else{8192})?;
 if v[0]=="signature"&&b.len()!=64{return Err(bad())}
 records.insert(name.to_string(),hash(&b));
 }
 // Strict complete inventory: no orphan, extra future or incomplete witness records.
 if records.len()!=6*n{return Err(bad())}
 for seq in 1..=n{for p in &pins[6..9]{for kind in ["reservation","signature"]{
 if !records.contains_key(&format!("{kind}-{p}-{genesis}-{seq}")){return Err(bad())}
 }}}
 let mut body=format!("PHOTON16-DTF003-SIGNING-INVENTORY-V1\n{genesis}\n{}\n{}\n",hash(pins.join("\n").as_bytes()),records.len());
 for (name,h) in records{body.push_str(&format!("{name} {h}\n"));}
 Ok(hash(body.as_bytes()))
}
fn checkpoint(g:&str,n:usize,c:&str,e:&str,s:&str,prev:&str,ids:&str)->String{
 format!("PHOTON16-DTF005-CHECKPOINT-V1\n{g}\n{n}\n{c}\n{e}\n{s}\n{prev}\n{ids}\n")
}
fn replay_checkpoints(root:&Path,g:&str,ids:&str,pin:&str,certs:&Path)->io::Result<(usize,String,String)>{
 let mut n=0;for e in fs::read_dir(root)?{let e=e?;if e.file_name()=="custody.lock"{continue}n+=1;if n>1024{return Err(bad())}}
 let mut prev="0".repeat(64);let mut last=String::new();
 for seq in 1..=n{
 let b=read(&root.join(format!("checkpoint-{seq}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="DTF005-SIGNED-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if t.len()!=9||t[0]!="PHOTON16-DTF005-CHECKPOINT-V1"||t[1]!=g||t[2]!=seq.to_string()||!t[3..7].iter().all(|x|digest(x))||t[6]!=prev||t[7]!=ids||!t[8].is_empty(){return Err(bad())}
 if t[3]!=hash(&read(&certs.join(format!("certificate-{seq}")),8192)?){return Err(bad())}
 ack_verify(&m,&k,&sig,pin)?;
 if format!("DTF005-SIGNED-V1\n{}\n{}\n{}\n",hex(&m),hex(&k),hex(&sig)).as_bytes()!=b{return Err(bad())}
 prev=hash(&b);last=String::from_utf8(m).map_err(|_|bad())?;
 }Ok((n,prev,last))
}
fn distributed_gate(r:&Path,evidence:&Path,signing:&Path,certs:&Path,anchors:&Path,g:&str,n:usize,pins:&[String],anchor:&str,expected:&str)->io::Result<()>{
 let (q,e,original)=quarantine(evidence,pins)?;
 let s=signing_inventory(signing,g,n,pins)?;
 let ids9=hash(pins.join("\n").as_bytes());let ids=hash(pins.iter().map(String::as_str).chain([anchor]).collect::<Vec<_>>().join("\n").as_bytes());
 let mut count=0;for item in fs::read_dir(certs)?{if item?.file_name()!="custody.lock"{count+=1;if count>1024{return Err(bad())}}}
 if count!=n{return Err(bad())}
 let mut c="0".repeat(64);
 for seq in 1..=n{
 let rb=read(&r.join(format!("succession-{seq}")),4400000)?;
 let rv:Vec<_>=std::str::from_utf8(&rb).map_err(|_|bad())?.split('\n').collect();
 let msg=certificate(g,seq,&hash(&unhex(rv[4])?),&hash(&rb),&c,&ids9);
 let b=read(&certs.join(format!("certificate-{seq}")),8192)?;
 verify_retained(std::str::from_utf8(&b).map_err(|_|bad())?,msg.as_bytes(),pins,evidence,signing,&original,&q)?;
 c=hash(&b);
 }
 let (f,prev,last)=replay_checkpoints(anchors,g,&ids,anchor,certs)?;
 if f!=n||prev!=expected{return Err(bad())}
 if n==0{if !original.is_empty()||!q.is_empty(){return Err(bad())}return Ok(())}
 let v:Vec<_>=last.split('\n').collect();
 if v[3]!=c||v[4]!=e||v[5]!=s{return Err(bad())}Ok(())
}

fn observe_record(b:&[u8],seq:usize,head:&str,prev:&str,pins:&[String],ack:&str,recipient:&str,pin:&str)->io::Result<String>{
 let v:Vec<_>=std::str::from_utf8(b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=9||v[0]!="ITA001-REGISTRY-V1"||v[1]!=seq.to_string()||v[2]!=prev||!v[8].is_empty(){return Err(bad())}
 let old=unhex(v[3])?;let new=unhex(v[4])?;let m=unhex(v[5])?;let k=unhex(v[6])?;let sig=unhex(v[7])?;
 let h=hash(&new);if hash(&old)!=head||h==head{return Err(bad())}
 let o=snapshot(std::str::from_utf8(&old).map_err(|_|bad())?,pins,ack,recipient)?;
 let x=snapshot(std::str::from_utf8(&new).map_err(|_|bad())?,pins,ack,recipient)?;
 if !monotonic(&o,&x)||m!=format!("PHOTON16-TC007-SUCCESSION-V1\n{head}\n{h}\n{}\n{}\n",o.len(),x.len()).as_bytes(){return Err(bad())}
 ack_verify(&m,&k,&sig,pin)?;Ok(h)
}
fn inventory(root:&Path)->io::Result<BTreeMap<usize,String>>{
 let mut rows=BTreeMap::new();
 for e in fs::read_dir(root)?{
 let e=e?;let name=e.file_name();let name=name.to_str().ok_or_else(bad)?;
 if name=="custody.lock"{continue}
 let n:usize=name.strip_prefix("succession-").ok_or_else(bad)?.parse().map_err(|_|bad())?;
 if n==0||n>1024||name!=format!("succession-{n}"){return Err(bad())}
 let b=read(&e.path(),4400000)?;rows.insert(n,hash(&b));
 }Ok(rows)
}
fn shape(b:&[u8])->&'static str{
 if b.is_empty(){"EMPTY"}else if !b.ends_with(b"\n")||b.split(|x|*x==b'\n').count()<9{"INCOMPLETE_SHAPE"}else{"INVALID_OR_CONFLICTING"}
}
fn observe(a:&[String])->io::Result<String>{
 // Read-only source inventory; no registry lock creation or repair.
 // CLI: root genesis F1 F2 F3 A D T expected-record-head
 if a.len()!=11{return Err(bad())}
 if !a[2..].iter().all(|x|digest(x))||a[3..9].iter().collect::<BTreeSet<_>>().len()!=6{return Err(bad())}
 let root=fs::canonicalize(&a[1])?;let rows=inventory(&root)?;
 let mut report=String::from("TDQ002-OBSERVATION-V1\n");let mut head=a[2].clone();let mut prev="0".repeat(64);let mut next=1;let mut blocked=false;
 for (n,d) in &rows{
 let b=read(&root.join(format!("succession-{n}")),4400000)?;if hash(&b)!=*d{return Err(bad())}
 let state=if blocked{"UNVERIFIED_AFTER_GAP"}else if *n!=next{blocked=true;"SEQUENCE_GAP"}else{
 match observe_record(&b,*n,&head,&prev,&a[3..6],&a[6],&a[7],&a[8]){
 Ok(h)=>{head=h;prev=d.clone();next+=1;"AUTHENTIC_PREFIX"}
 Err(_)=>{blocked=true;shape(&b)}
 }};
 report.push_str(&format!("{n} {} {d} {state}\n",b.len()));
 }
 if inventory(&root)?!=rows{return Err(bad())}
 report.push_str(&format!("PREFIX {} {head} {prev}\nREFERENCE {}\nAUTHORITY_HOLD\n",next-1,if !blocked&&prev==a[9]{"MATCH"}else{"HOLD"}));
 Ok(report)
}

// Content-addressed quarantine observation. The report is generated locally,
// not accepted from an untrusted caller. No source registry mutation.
fn record(a:&[String],report:&str)->String{
 format!("TDQ004-QUARANTINE-V1\n{}\n{}\n{}\n",a[2..9].join("\n"),a[9],hex(report.as_bytes()))
}
fn archive_index(root:&Path)->io::Result<BTreeMap<String,String>>{
 let mut m=BTreeMap::new();
 for item in fs::read_dir(root)?{let e=item?;let name=e.file_name();let n=name.to_str().ok_or_else(bad)?;
 if n=="custody.lock"{continue}
 let d=n.strip_prefix("observation-").ok_or_else(bad)?;if !digest(d)||m.len()>=1024{return Err(bad())}
 let b=read(&e.path(),262144)?;if hash(&b)!=d{return Err(bad())}
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=11||v[0]!="TDQ004-QUARANTINE-V1"||!v[1..9].iter().all(|x|digest(x))||!v[10].is_empty(){return Err(bad())}
 let report=unhex(v[9])?;if !report.starts_with(b"TDQ002-OBSERVATION-V1\n")||!report.ends_with(b"REFERENCE HOLD\nAUTHORITY_HOLD\n"){return Err(bad())}
 m.insert(n.to_string(),d.to_string());
 }Ok(m)
}

fn quarantine_frontier(m:&BTreeMap<String,String>)->String{
 let mut body=format!("PHOTON16-TDQ006-INVENTORY-V1\n{}\n",m.len());
 for (n,d) in m{body.push_str(&format!("{n} {d}\n"))}hash(body.as_bytes())
}

fn legacy_advancement(a:&[String],old:&str,next:&str,d:&str,n:usize)->String{
 format!("PHOTON16-IRC001-ADVANCEMENT-V1\n{}\n{}\n{old}\n{next}\n{d}\n{n}\n{}\n",a[2],hash(a[3..9].join("\n").as_bytes()),a[13])
}

fn bound_advancement(a:&[String],old:&str,next:&str,d:&str,n:usize,head:&str)->String{
 format!("PHOTON16-RAS002-ADVANCEMENT-V1\n{}\n{}\n{old}\n{next}\n{d}\n{n}\n{}\n{head}\n{}\n",a[2],hash(a[3..9].join("\n").as_bytes()),a[13],a[18])
}
fn migration_bound_advancement(a:&[String],old:&str,next:&str,d:&str,n:usize,head:&str)->String{
 format!("PHOTON16-RAS006-ADVANCEMENT-V1\n{}\n{}\n{old}\n{next}\n{d}\n{n}\n{}\n{head}\n{}\n{}\n{}\n",a[2],hash(a[3..9].join("\n").as_bytes()),a[13],a[18],a[27],a[24])
}
fn governance_bound(a:&[String],old:&str,next:&str,d:&str,n:usize,head:&str)->String{
 format!("PHOTON16-GCS001-ADVANCEMENT-V1\n{}\n{}\n{old}\n{next}\n{d}\n{n}\n{}\n{head}\n{}\n{}\n{}\n{}\n{}\n",a[2],hash(a[3..9].join("\n").as_bytes()),a[13],a[18],a[27],a[24],a[29],a[32])
}
fn proof_bytes(m:&str,k:&[u8],sig:&[u8])->String{
 format!("IRC003-AUTHORIZATION-V1\n{}\n{}\n{}\n",hex(m.as_bytes()),hex(k),hex(sig))
}
fn replay_authorizations(root:&Path,dst:&Path,cp:&Path,a:&[String],inventory:&BTreeMap<String,String>)->io::Result<String>{
 let mut count=0usize;
 for item in fs::read_dir(root)?{let e=item?;if e.file_name()=="custody.lock"{continue}count+=1;if count>1024{return Err(bad())}}
 if count!=inventory.len(){return Err(bad())}
 let mut reconstructed=BTreeMap::new();
 let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");
 for n in 1..=count{
 let b=read(&root.join(format!("authorization-{n}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="IRC003-AUTHORIZATION-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let msg=std::str::from_utf8(&m).map_err(|_|bad())?;
 let t:Vec<_>=msg.split('\n').collect();
 if (t.len()!=9&&t.len()!=11&&t.len()!=13&&t.len()!=15)||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");
 if inventory.get(&name).map(String::as_str)!=Some(d)||reconstructed.contains_key(&name){return Err(bad())}
 let ob=read(&dst.join(&name),262144)?;
 if hash(&ob)!=d{return Err(bad())}
 let obtext=std::str::from_utf8(&ob).map_err(|_|bad())?;
 let ov:Vec<_>=obtext.split('\n').collect();
 if ov.len()!=11||ov[1..8]!=a[2..9].iter().map(String::as_str).collect::<Vec<_>>()[..]{return Err(bad())}
 let old=quarantine_frontier(&reconstructed);
 reconstructed.insert(name,d.to_string());let next=quarantine_frontier(&reconstructed);
 let expected=if n<=legacy_boundary(a)?{
 legacy_advancement(a,&old,&next,d,n)
 }else{
 let head=if n==1{"0".repeat(64)}else{hash(&read(&cp.join(format!("checkpoint-{}",n-1)),8192)?)};
 if n<=a[30].parse::<usize>().map_err(|_|bad())?{bound_advancement(a,&old,&next,d,n,&head)}else if n<=a[33].parse::<usize>().map_err(|_|bad())?{migration_bound_advancement(a,&old,&next,d,n,&head)}else{governance_bound(a,&old,&next,d,n,&head)}
 };
 if msg!=expected||proof_bytes(msg,&k,&sig).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[13])?;
 chain.push_str(&format!("{n} {}\n",hash(&b)));
 }
 if &reconstructed!=inventory{return Err(bad())}
 Ok(hash(chain.as_bytes()))
}
fn persist_exact(root:&Path,name:&str,b:&[u8],cap:u64)->io::Result<()>{
 if b.len() as u64>cap{return Err(bad())}
 let p=root.join(name);let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&p)?;
 f.write_all(b)?;f.sync_all()?;fs::File::open(root)?.sync_all()?;
 if read(&p,cap)?!=b{return Err(bad())}Ok(())
}

fn checkpoint_message(a:&[String],n:usize,fa:&str,fq:&str,prev:&str)->String{
 format!("PHOTON16-IRC005-CHECKPOINT-V1\n{}\n{n}\n{fa}\n{fq}\n{prev}\n{}\n{}\n",a[2],hash(a[3..9].iter().chain([&a[13]]).map(String::as_str).collect::<Vec<_>>().join("\n").as_bytes()),a[18])
}
fn checkpoint_replay(root:&Path,ar:&Path,dst:&Path,a:&[String],full:&BTreeMap<String,String>)->io::Result<(usize,String)>{
 let mut count=0usize;
 for e in fs::read_dir(root)?{if e?.file_name()=="custody.lock"{continue}count+=1;if count>1024{return Err(bad())}}
 if count>full.len(){return Err(bad())}
 let mut q=BTreeMap::new();let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");let mut prev="0".repeat(64);
 for n in 1..=count{
 let proof=read(&ar.join(format!("authorization-{n}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&proof).map_err(|_|bad())?.split('\n').collect();if v.len()!=5{return Err(bad())}
 let m=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();if (t.len()!=9&&t.len()!=11&&t.len()!=13&&t.len()!=15)||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");if full.get(&name).map(String::as_str)!=Some(d)||q.insert(name,d.to_string()).is_some(){return Err(bad())}
 chain.push_str(&format!("{n} {}\n",hash(&proof)));
 let expected=checkpoint_message(a,n,&hash(chain.as_bytes()),&quarantine_frontier(&q),&prev);
 let b=read(&root.join(format!("checkpoint-{n}")),8192)?;
 let x:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if x.len()!=5||x[0]!="IRC005-SIGNED-CHECKPOINT-V1"||!x[4].is_empty(){return Err(bad())}
 let msg=unhex(x[1])?;let k=unhex(x[2])?;let sig=unhex(x[3])?;
 if msg!=expected.as_bytes()||format!("IRC005-SIGNED-CHECKPOINT-V1\n{}\n{}\n{}\n",hex(&msg),hex(&k),hex(&sig)).as_bytes()!=b{return Err(bad())}
 ack_verify(&msg,&k,&sig,&a[18])?;prev=hash(&b);
 }Ok((count,prev))
}

fn legacy_boundary(a:&[String])->io::Result<usize>{
 let n=a[22].parse::<usize>().map_err(|_|bad())?;
 if n>1024||n.to_string()!=a[22]{return Err(bad())}Ok(n)
}
fn migration_message(a:&[String],n:usize,fa:&str,fq:&str,head:&str)->String{
 format!("PHOTON16-RAS004-MIGRATION-V1\n{}\n{n}\n{fa}\n{fq}\n{head}\nPHOTON16-RAS002-ADVANCEMENT-V1\n{}\n{}\n",a[2],hash(a[3..9].iter().chain([&a[13],&a[18]]).map(String::as_str).collect::<Vec<_>>().join("\n").as_bytes()),a[24])
}
fn migration_prefix(ar:&Path,cp:&Path,full:&BTreeMap<String,String>,n:usize)->io::Result<(String,String,String)>{
 if n>full.len(){return Err(bad())}
 let mut q=BTreeMap::new();let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");
 for i in 1..=n{
 let b=read(&ar.join(format!("authorization-{i}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();if v.len()!=5{return Err(bad())}
 let m=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if t.len()!=9||t[0]!="PHOTON16-IRC001-ADVANCEMENT-V1"||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");if full.get(&name).map(String::as_str)!=Some(d)||q.insert(name,d.to_string()).is_some(){return Err(bad())}
 chain.push_str(&format!("{i} {}\n",hash(&b)));
 }
 let h=if n==0{"0".repeat(64)}else{hash(&read(&cp.join(format!("checkpoint-{n}")),8192)?)};
 Ok((hash(chain.as_bytes()),quarantine_frontier(&q),h))
}
fn migration_record(m:&str,k:&[u8],sig:&[u8])->String{
 format!("RAS004-SIGNED-MIGRATION-V1\n{}\n{}\n{}\n",hex(m.as_bytes()),hex(k),hex(sig))
}
fn migration_read(root:&Path,a:&[String])->io::Result<(usize,String,Vec<u8>)>{
 let b=read(&root.join("migration-1"),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="RAS004-SIGNED-MIGRATION-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let msg=std::str::from_utf8(&m).map_err(|_|bad())?;
 let t:Vec<_>=msg.split('\n').collect();if t.len()!=10||t[0]!="PHOTON16-RAS004-MIGRATION-V1"{return Err(bad())}
 let n=t[2].parse::<usize>().map_err(|_|bad())?;
 if n>1024||n.to_string()!=t[2]||migration_record(msg,&k,&sig).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[24])?;Ok((n,msg.to_string(),b))
}
fn migration_inventory(root:&Path)->io::Result<bool>{
 let mut found=false;
 for e in fs::read_dir(root)?{let e=e?;let name=e.file_name();if name=="custody.lock"{continue}if name!="migration-1"||found{return Err(bad())}found=true;}
 Ok(found)
}
fn upgrade_message(a:&[String],n:usize,fa:&str,fq:&str,head:&str)->String{
 format!("PHOTON16-RAS006-UPGRADE-V1\n{}\n{}\n{n}\n{fa}\n{fq}\n{head}\nPHOTON16-RAS006-ADVANCEMENT-V1\n{}\n",a[2],a[27],a[24])
}
fn upgrade_read(root:&Path,a:&[String])->io::Result<(usize,String,Vec<u8>)>{
 let b=read(&root.join("upgrade-1"),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="RAS006-SIGNED-UPGRADE-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let msg=std::str::from_utf8(&m).map_err(|_|bad())?;
 let t:Vec<_>=msg.split('\n').collect();if t.len()!=10||t[0]!="PHOTON16-RAS006-UPGRADE-V1"{return Err(bad())}
 let n=t[3].parse::<usize>().map_err(|_|bad())?;
 if n>1024||n.to_string()!=t[3]||format!("RAS006-SIGNED-UPGRADE-V1\n{}\n{}\n{}\n",hex(&m),hex(&k),hex(&sig)).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[24])?;Ok((n,msg.to_string(),b))
}
fn upgrade_inventory(root:&Path)->io::Result<bool>{
 let mut found=false;for e in fs::read_dir(root)?{let e=e?;let name=e.file_name();if name=="custody.lock"{continue}if name!="upgrade-1"||found{return Err(bad())}found=true;}Ok(found)
}
fn upgrade_prefix(ar:&Path,cp:&Path,full:&BTreeMap<String,String>,n:usize)->io::Result<(String,String,String)>{
 if n>full.len(){return Err(bad())}
 let mut q=BTreeMap::new();let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");
 for i in 1..=n{
 let b=read(&ar.join(format!("authorization-{i}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();if v.len()!=5{return Err(bad())}
 let m=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if (t.len()!=9&&t.len()!=11)||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");if full.get(&name).map(String::as_str)!=Some(d)||q.insert(name,d.to_string()).is_some(){return Err(bad())}
 chain.push_str(&format!("{i} {}\n",hash(&b)));
 }
 let h=if n==0{"0".repeat(64)}else{hash(&read(&cp.join(format!("checkpoint-{n}")),8192)?)};
 Ok((hash(chain.as_bytes()),quarantine_frontier(&q),h))
}
fn succession_message(a:&[String],n:usize,fa:&str,fq:&str,head:&str)->String{
 format!("PHOTON16-GCS001-SUCCESSION-V1\n{}\n{}\n{}\n{n}\n{fa}\n{fq}\n{head}\nPHOTON16-GCS001-ADVANCEMENT-V1\n{}\n",a[2],a[27],a[29],a[24])
}
fn succession_read(root:&Path,a:&[String])->io::Result<(usize,String,Vec<u8>)>{
 let b=read(&root.join("succession-1"),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="GCS001-SIGNED-SUCCESSION-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let msg=std::str::from_utf8(&m).map_err(|_|bad())?;
 let t:Vec<_>=msg.split('\n').collect();if t.len()!=11||t[0]!="PHOTON16-GCS001-SUCCESSION-V1"{return Err(bad())}
 let n=t[4].parse::<usize>().map_err(|_|bad())?;
 if n>1024||n.to_string()!=t[4]||format!("GCS001-SIGNED-SUCCESSION-V1\n{}\n{}\n{}\n",hex(&m),hex(&k),hex(&sig)).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[24])?;Ok((n,msg.to_string(),b))
}
fn succession_inventory(root:&Path)->io::Result<bool>{
 let mut found=false;for e in fs::read_dir(root)?{let e=e?;let name=e.file_name();if name=="custody.lock"{continue}if name!="succession-1"||found{return Err(bad())}found=true;}Ok(found)
}
fn succession_prefix(ar:&Path,cp:&Path,full:&BTreeMap<String,String>,n:usize)->io::Result<(String,String,String)>{
 if n>full.len(){return Err(bad())}
 let mut q=BTreeMap::new();let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");
 for i in 1..=n{
 let b=read(&ar.join(format!("authorization-{i}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();if v.len()!=5{return Err(bad())}
 let m=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if (t.len()!=9&&t.len()!=11&&t.len()!=13)||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");if full.get(&name).map(String::as_str)!=Some(d)||q.insert(name,d.to_string()).is_some(){return Err(bad())}
 chain.push_str(&format!("{i} {}\n",hash(&b)));
 }
 let h=if n==0{"0".repeat(64)}else{hash(&read(&cp.join(format!("checkpoint-{n}")),8192)?)};
 Ok((hash(chain.as_bytes()),quarantine_frontier(&q),h))
}
fn complete_gate(n:usize,count:usize,actual:&str,expected:&str)->io::Result<()>{
 if n!=count||actual!=expected{return Err(bad())}Ok(())
}
fn frontier_message(a:&[String],n:usize,fa:&str,fq:&str,head:&str)->String{
 format!("PHOTON16-GCS003-FRONTIER-V1\n{}\n{n}\n{fa}\n{fq}\n{head}\n{}\n{}\n{}\n{}\n{}\n",a[2],a[27],a[29],a[32],hash(a[3..9].iter().chain([&a[13],&a[18],&a[24]]).map(String::as_str).collect::<Vec<_>>().join("\n").as_bytes()),a[35])
}
fn frontier_chain_message(frontier:&str,seq:usize,previous:&str)->String{
 format!("PHOTON16-GCS003-ANCHOR-V1\n{seq}\n{previous}\n{}\n",hex(frontier.as_bytes()))
}
fn frontier_record(m:&str,k:&[u8],sig:&[u8])->String{
 format!("GCS003-SIGNED-FRONTIER-V1\n{}\n{}\n{}\n",hex(m.as_bytes()),hex(k),hex(sig))
}
fn full_prefix(ar:&Path,cp:&Path,full:&BTreeMap<String,String>,n:usize)->io::Result<(String,String,String)>{
 if n>full.len(){return Err(bad())}
 let mut q=BTreeMap::new();let mut chain=String::from("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n");
 for i in 1..=n{
 let b=read(&ar.join(format!("authorization-{i}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();if v.len()!=5{return Err(bad())}
 let m=unhex(v[1])?;let t:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if ![9,11,13,15].contains(&t.len())||!digest(t[5]){return Err(bad())}
 let d=t[5];let name=format!("observation-{d}");if full.get(&name).map(String::as_str)!=Some(d)||q.insert(name,d.to_string()).is_some(){return Err(bad())}
 chain.push_str(&format!("{i} {}\n",hash(&b)));
 }
 let h=if n==0{"0".repeat(64)}else{hash(&read(&cp.join(format!("checkpoint-{n}")),8192)?)};
 Ok((hash(chain.as_bytes()),quarantine_frontier(&q),h))
}
fn frontier_replay(root:&Path,ar:&Path,cp:&Path,a:&[String],full:&BTreeMap<String,String>,minimum:usize)->io::Result<(usize,Option<usize>,String)>{
 let mut count=0usize;
 for e in fs::read_dir(root)?{if e?.file_name()=="custody.lock"{continue}count+=1;if count>1024{return Err(bad())}}
 let mut prev="0".repeat(64);let mut last=None;
 for seq in 1..=count{
 let b=read(&root.join(format!("frontier-{seq}")),8192)?;
 let v:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if v.len()!=5||v[0]!="GCS003-SIGNED-FRONTIER-V1"||!v[4].is_empty(){return Err(bad())}
 let m=unhex(v[1])?;let k=unhex(v[2])?;let sig=unhex(v[3])?;
 let msg=std::str::from_utf8(&m).map_err(|_|bad())?;
 let t:Vec<_>=msg.split('\n').collect();if t.len()!=5||t[0]!="PHOTON16-GCS003-ANCHOR-V1"{return Err(bad())}
 let f=unhex(t[3])?;let f=std::str::from_utf8(&f).map_err(|_|bad())?;
 let fields:Vec<_>=f.split('\n').collect();if fields.len()!=12||fields[0]!="PHOTON16-GCS003-FRONTIER-V1"{return Err(bad())}
 let n=fields[2].parse::<usize>().map_err(|_|bad())?;
 if n<minimum||n>full.len()||last.map_or(false,|old|n<=old){return Err(bad())}
 let (fa,fq,head)=full_prefix(ar,cp,full,n)?;
 let canonical=frontier_chain_message(&frontier_message(a,n,&fa,&fq,&head),seq,&prev);
 if msg!=canonical||frontier_record(msg,&k,&sig).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[35])?;prev=hash(&b);last=Some(n);
 }Ok((count,last,prev))
}
fn admission_gate(mode:&str,n:usize,total:usize,anchor:Option<usize>)->io::Result<()>{
 if anchor!=Some(n){return Err(bad())}
 let expected=if mode=="checkpoint-propose"||mode=="checkpoint-retain"{n.checked_add(1).ok_or_else(bad)?}else{n};
 if total!=expected{return Err(bad())}Ok(())
}
fn intent(n:usize,a:&[String],old:&str,next:&str,d:&str,proof:&str)->String{
 format!("PHOTON16-DAT001-INTENT-V1\n{n}\n{}\n{old}\n{next}\n{d}\n{}\n{}\n{}\n{}\n{}\n{}\n",a[2],hash(proof.as_bytes()),a[21],a[27],a[29],a[32],a[38])
}
fn completion(n:usize,i:&str)->String{format!("PHOTON16-DAT001-COMPLETE-V1\n{n}\n{}\n",hash(i.as_bytes()))}
fn transaction_gate(root:&Path,ar:&Path,dst:&Path,a:&[String],full:&BTreeMap<String,String>)->io::Result<(usize,String)>{
 let mut count=0usize;for e in fs::read_dir(root)?{if e?.file_name()=="custody.lock"{continue}count+=1;if count>2048{return Err(bad())}}
 if count%2!=0{return Err(bad())}
 let mut prev=String::from("PHOTON16-DAT001-INVENTORY-V1\n");let mut last=0;
 for seq in 1..=count/2{
 let b=read(&root.join(format!("intent-{seq}")),8192)?;
 let i=std::str::from_utf8(&b).map_err(|_|bad())?;let t:Vec<_>=i.split('\n').collect();
 if t.len()!=13||t[0]!="PHOTON16-DAT001-INTENT-V1"||!t[12].is_empty()||!t[2..12].iter().all(|x|digest(x)){return Err(bad())}
 let n:usize=t[1].parse().map_err(|_|bad())?;if n==0||n>full.len()||n.to_string()!=t[1]||(seq>1&&n!=last+1)||t[2]!=a[2]||t[8]!=a[27]||t[9]!=a[29]||t[10]!=a[32]{return Err(bad())}
 let proof=read(&ar.join(format!("authorization-{n}")),8192)?;if hash(&proof)!=t[6]{return Err(bad())}
 let pv:Vec<_>=std::str::from_utf8(&proof).map_err(|_|bad())?.split('\n').collect();if pv.len()!=5{return Err(bad())}
 let pm=unhex(pv[1])?;let p:Vec<_>=std::str::from_utf8(&pm).map_err(|_|bad())?.split('\n').collect();
 if p.len()!=15||p[0]!="PHOTON16-GCS001-ADVANCEMENT-V1"||p[3]!=t[3]||p[4]!=t[4]||p[5]!=t[5]||p[6]!=t[1]||p[8]!=t[7]{return Err(bad())}
 let name=format!("observation-{}",t[5]);if full.get(&name).map(String::as_str)!=Some(t[5])||hash(&read(&dst.join(name),262144)?)!=t[5]{return Err(bad())}
 let c=read(&root.join(format!("complete-{seq}")),8192)?;if c!=completion(n,i).as_bytes(){return Err(bad())}
 prev.push_str(&format!("{seq} {} {}\n",hash(&b),hash(&c)));last=n;
 }
 if count>0&&last!=full.len(){return Err(bad())}
 Ok((count/2,hash(prev.as_bytes())))
}
fn enrollment_message(a:&[String],n:usize,fa:&str,fq:&str,head:&str,frontier:&str)->String{
 format!("PHOTON16-DAT003-ENROLLMENT-V1\n{}\n{n}\n{fa}\n{fq}\n{head}\n{frontier}\n{}\n{}\n{}\n{}\n",a[2],a[27],a[29],a[32],a[42])
}
fn enrollment_read(root:&Path,a:&[String])->io::Result<(usize,Vec<u8>,String)>{
 let mut count=0;for e in fs::read_dir(root)?{let name=e?.file_name();if name=="custody.lock"{continue}if name!="enrollment-1"{return Err(bad())}count+=1;}
 if count!=1{return Err(bad())}
 let b=read(&root.join("enrollment-1"),8192)?;if hash(&b)!=a[43]{return Err(bad())}
 let t:Vec<_>=std::str::from_utf8(&b).map_err(|_|bad())?.split('\n').collect();
 if t.len()!=5||t[0]!="DAT003-SIGNED-ENROLLMENT-V1"||!t[4].is_empty(){return Err(bad())}
 let m=unhex(t[1])?;let k=unhex(t[2])?;let sig=unhex(t[3])?;
 if format!("DAT003-SIGNED-ENROLLMENT-V1\n{}\n{}\n{}\n",hex(&m),hex(&k),hex(&sig)).as_bytes()!=b{return Err(bad())}
 ack_verify(&m,&k,&sig,&a[42])?;
 let p:Vec<_>=std::str::from_utf8(&m).map_err(|_|bad())?.split('\n').collect();
 if p.len()!=12||p[0]!="PHOTON16-DAT003-ENROLLMENT-V1"||p[1]!=a[2]||p[7]!=a[27]||p[8]!=a[29]||p[9]!=a[32]||p[10]!=a[42]||!p[11].is_empty()||!p[3..7].iter().all(|x|digest(x)){return Err(bad())}
 let n:usize=p[2].parse().map_err(|_|bad())?;if n>1024||n.to_string()!=p[2]{return Err(bad())}
 let frontier=p[6].to_string();Ok((n,m,frontier))
}
fn mandatory_count(full:usize,boundary:usize,count:usize)->io::Result<()>{
 if full.checked_sub(boundary)!=Some(count){return Err(bad())}Ok(())
}
fn execute(mut a:Vec<String>)->io::Result<String>{
 // GCS001 layout plus anchor root, witness pin/key/signature, expected retained anchor digest.

 if a.len()!=44||!a[2..10].iter().all(|x|digest(x))||![11,13,18,21,24,27,29,32,35,38,40,42,43].iter().all(|i|digest(&a[*i]))||a[3..9].iter().chain([&a[13],&a[18],&a[24],&a[35],&a[42]]).collect::<BTreeSet<_>>().len()!=11{return Err(bad())}
 if !["frontier-audit","frontier-propose","frontier-retain","audit","propose","retain","checkpoint-propose","checkpoint-retain"].contains(&a[12].as_str()){return Err(bad())}
 let roots=[fs::canonicalize(&a[1])?,fs::canonicalize(&a[10])?,fs::canonicalize(&a[16])?,fs::canonicalize(&a[17])?,fs::canonicalize(&a[23])?,fs::canonicalize(&a[28])?,fs::canonicalize(&a[31])?,fs::canonicalize(&a[34])?,fs::canonicalize(&a[39])?,fs::canonicalize(&a[41])?];
 for i in 0..10{for j in 0..i{if roots[i].starts_with(&roots[j])||roots[j].starts_with(&roots[i]){return Err(bad())}}}
 let dst=&roots[1];let ar=&roots[2];let cp=&roots[3];let mr=&roots[4];let ur=&roots[5];let sr=&roots[6];let fr=&roots[7];let tr=&roots[8];let er=&roots[9];
 let _q=custody_lock::CustodyLock::acquire(dst)?;let _a=custody_lock::CustodyLock::acquire(ar)?;let _c=custody_lock::CustodyLock::acquire(cp)?;let _m=custody_lock::CustodyLock::acquire(mr)?;let _u=custody_lock::CustodyLock::acquire(ur)?;let _s=custody_lock::CustodyLock::acquire(sr)?;let _f=custody_lock::CustodyLock::acquire(fr)?;let _t=custody_lock::CustodyLock::acquire(tr)?;let _e=custody_lock::CustodyLock::acquire(er)?;
 if !migration_inventory(mr)?||!upgrade_inventory(ur)?||!succession_inventory(sr)?{return Err(bad())}
 let (l,mm,mb)=migration_read(mr,&a)?;let (u,um,ub)=upgrade_read(ur,&a)?;let (v,sm,sb)=succession_read(sr,&a)?;
 if l>u||u>v||hash(&mb)!=a[27]||hash(&ub)!=a[29]||hash(&sb)!=a[32]{return Err(bad())}
 a[22]=l.to_string();a[30]=u.to_string();a[33]=v.to_string();
 let full=archive_index(dst)?;let fq=quarantine_frontier(&full);if fq!=a[11]{return Err(bad())}
 let fa=replay_authorizations(ar,dst,cp,&a,&full)?;
 let tx=transaction_gate(tr,ar,dst,&a,&full)?;if tx.1!=a[40]{return Err(bad())}
 let (boundary,enrolled,anchor)=enrollment_read(er,&a)?;mandatory_count(full.len(),boundary,tx.0)?;
 let (efa,efq,eh)=full_prefix(ar,cp,&full,boundary)?;
 if enrolled!=enrollment_message(&a,boundary,&efa,&efq,&eh,&anchor).as_bytes(){return Err(bad())}
 let (n,head)=checkpoint_replay(cp,ar,dst,&a,&full)?;
 if head!=a[21]||n<v{return Err(bad())}
 let checkpointing=a[12]=="checkpoint-propose"||a[12]=="checkpoint-retain";
 if checkpointing{if full.len()!=n+1{return Err(bad())}}else{complete_gate(n,full.len(),&head,&a[21])?;}
 let (ma,mq,mc)=migration_prefix(ar,cp,&full,l)?;
 let (ua,uq,uc)=upgrade_prefix(ar,cp,&full,u)?;
 let (sa,sq,sc)=succession_prefix(ar,cp,&full,v)?;
 if mm!=migration_message(&a,l,&ma,&mq,&mc)||um!=upgrade_message(&a,u,&ua,&uq,&uc)||sm!=succession_message(&a,v,&sa,&sq,&sc){return Err(bad())}
 let prior=frontier_replay(fr,ar,cp,&a,&full,v)?;
 let mut found=false;for seq in 1..=prior.0{let b=read(&fr.join(format!("frontier-{seq}")),8192)?;if hash(&b)==anchor{found=true;break}}if !found{return Err(bad())}
 if prior.2!=a[38]||prior.1.map_or(false,|last|last>n){return Err(bad())}
 let unchanged=||->io::Result<()>{
 if !migration_inventory(mr)?||!upgrade_inventory(ur)?||!succession_inventory(sr)?||read(&mr.join("migration-1"),8192)?!=mb||read(&ur.join("upgrade-1"),8192)?!=ub||read(&sr.join("succession-1"),8192)?!=sb||archive_index(dst)?!=full||replay_authorizations(ar,dst,cp,&a,&full)?!=fa||checkpoint_replay(cp,ar,dst,&a,&full)?!=(n,head.clone()){return Err(bad())}Ok(())
 };
 let governance_unchanged=||->io::Result<()>{
 if !migration_inventory(mr)?||!upgrade_inventory(ur)?||!succession_inventory(sr)?||read(&mr.join("migration-1"),8192)?!=mb||read(&ur.join("upgrade-1"),8192)?!=ub||read(&sr.join("succession-1"),8192)?!=sb{return Err(bad())}Ok(())
 };
 if !a[12].starts_with("frontier-"){
 admission_gate(&a[12],n,full.len(),prior.1)?;
 unchanged()?;if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 if a[12]=="audit"{
 return Ok(format!("FRONTIER_GATED_INVENTORY {n} {fq} {fa} {head} {} AUTHORITY_HOLD",prior.2)+"\n")
 }
 if checkpointing{
 let m=checkpoint_message(&a,n+1,&fa,&fq,&head);
 if a[12]=="checkpoint-propose"{return Ok(format!("{m}"))}
 let k=read(Path::new(&a[19]),44)?;let sig=read(Path::new(&a[20]),64)?;
 ack_verify(m.as_bytes(),&k,&sig,&a[18])?;
 unchanged()?;if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 let b=format!("IRC005-SIGNED-CHECKPOINT-V1\n{}\n{}\n{}\n",hex(m.as_bytes()),hex(&k),hex(&sig));
 persist_exact(cp,&format!("checkpoint-{}",n+1),b.as_bytes(),8192)?;
 let h=hash(b.as_bytes());governance_unchanged()?;
 if archive_index(dst)?!=full||replay_authorizations(ar,dst,cp,&a,&full)?!=fa||checkpoint_replay(cp,ar,dst,&a,&full)?!=(n+1,h.clone())||frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 return Ok(format!("FRONTIER_GATED_CHECKPOINT_RETAINED {} {fa} {fq} {h} {} FRONTIER_REQUIRED AUTHORITY_HOLD",n+1,prior.2)+"\n")
 }
 let report=observe(&a[..10])?;
 if !report.ends_with("REFERENCE HOLD\nAUTHORITY_HOLD\n"){return Err(bad())}
 let body=record(&a,&report);if body.len()>262144{return Err(bad())}
 let d=hash(body.as_bytes());let name=format!("observation-{d}");
 if full.contains_key(&name)||full.len()>=1024{return Err(bad())}
 let mut next_inventory=full.clone();next_inventory.insert(name.clone(),d.clone());let next=quarantine_frontier(&next_inventory);
 let message=governance_bound(&a,&fq,&next,&d,n+1,&head);
 unchanged()?;if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 if a[12]=="propose"{return Ok(format!("{message}"))}
 let k=read(Path::new(&a[14]),44)?;let sig=read(Path::new(&a[15]),64)?;
 ack_verify(message.as_bytes(),&k,&sig,&a[13])?;
 unchanged()?;if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 let proof=proof_bytes(&message,&k,&sig);
 if tx.0>=1024||transaction_gate(tr,ar,dst,&a,&full)?!=tx{return Err(bad())}
 let seq=tx.0+1;let it=intent(n+1,&a,&fq,&next,&d,&proof);
 persist_exact(tr,&format!("intent-{seq}"),it.as_bytes(),8192)?;
 persist_exact(ar,&format!("authorization-{}",n+1),proof.as_bytes(),8192)?;
 persist_exact(dst,&name,body.as_bytes(),262144)?;
 governance_unchanged()?;
 if archive_index(dst)?!=next_inventory{return Err(bad())}
 let next_fa=replay_authorizations(ar,dst,cp,&a,&next_inventory)?;
 if checkpoint_replay(cp,ar,dst,&a,&next_inventory)?!=(n,head.clone())||frontier_replay(fr,ar,cp,&a,&next_inventory,v)?!=prior{return Err(bad())}
 let ct=completion(n+1,&it);persist_exact(tr,&format!("complete-{seq}"),ct.as_bytes(),8192)?;
 let final_tx=transaction_gate(tr,ar,dst,&a,&next_inventory)?;if final_tx.0!=seq{return Err(bad())}mandatory_count(next_inventory.len(),boundary,final_tx.0)?;if enrollment_read(er,&a)?!=(boundary,enrolled,anchor){return Err(bad())}
 return Ok(format!("TRANSACTION_RETAINED {} ",final_tx.1)+&format!("FRONTIER_GATED_RECOVERY_RETAINED {fq} {next} {d} {next_fa} {head} {} CHECKPOINT_REQUIRED AUTHORITY_HOLD",prior.2)+"\n")
 }
 let f=frontier_message(&a,n,&fa,&fq,&head);
 unchanged()?;
 if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 if a[12]=="frontier-audit"{
 if prior.1!=Some(n){return Err(bad())}
 return Ok(format!("GOVERNANCE_FRONTIER {} {} {} AUTHORITY_HOLD",n,hash(f.as_bytes()),prior.2)+"\n")
 }
 if prior.0>=1024||prior.1.map_or(false,|old|n<=old){return Err(bad())}
 let m=frontier_chain_message(&f,prior.0+1,&prior.2);
 if a[12]=="frontier-propose"{return Ok(format!("{m}"))}
 let k=read(Path::new(&a[36]),44)?;let sig=read(Path::new(&a[37]),64)?;
 ack_verify(m.as_bytes(),&k,&sig,&a[35])?;unchanged()?;
 if frontier_replay(fr,ar,cp,&a,&full,v)?!=prior{return Err(bad())}
 let b=frontier_record(&m,&k,&sig);persist_exact(fr,&format!("frontier-{}",prior.0+1),b.as_bytes(),8192)?;
 let h=hash(b.as_bytes());unchanged()?;
 if frontier_replay(fr,ar,cp,&a,&full,v)?!=(prior.0+1,Some(n),h.clone()){return Err(bad())}
 Ok(format!("GOVERNANCE_FRONTIER_RETAINED {n} {} {h} AUTHORITY_HOLD",hash(f.as_bytes()))+"\n")
}
fn request(b:&[u8])->io::Result<&str>{
 match b{b"audit\n"=>Ok("audit"),b"propose\n"=>Ok("propose"),b"retain\n"=>Ok("retain"),b"checkpoint-propose\n"=>Ok("checkpoint-propose"),b"checkpoint-retain\n"=>Ok("checkpoint-retain"),b"frontier-audit\n"=>Ok("frontier-audit"),b"frontier-propose\n"=>Ok("frontier-propose"),b"frontier-retain\n"=>Ok("frontier-retain"),_=>Err(bad())}
}
use std::os::unix::{net::{UnixListener,UnixStream},io::AsRawFd,fs::{PermissionsExt,MetadataExt}};
use std::time::{Duration,Instant};
#[repr(C)]struct Ucred{pid:i32,uid:u32,gid:u32}
extern "C"{fn getsockopt(fd:i32,level:i32,optname:i32,optval:*mut std::ffi::c_void,optlen:*mut u32)->i32;fn geteuid()->u32;}
fn peer_uid(s:&UnixStream)->io::Result<u32>{
 let mut c=Ucred{pid:0,uid:0,gid:0};let mut len=std::mem::size_of::<Ucred>() as u32;
 let rc=unsafe{getsockopt(s.as_raw_fd(),1,17,(&mut c as *mut Ucred).cast(),&mut len)};
 if rc!=0{return Err(io::Error::last_os_error())}if len!=std::mem::size_of::<Ucred>() as u32{return Err(bad())}Ok(c.uid)
}
fn bounded(s:&mut UnixStream,limit:Duration)->io::Result<String>{
 let deadline=Instant::now()+limit;let mut b=Vec::new();
 loop{let left=deadline.checked_duration_since(Instant::now()).ok_or_else(bad)?;
 if left.is_zero(){return Err(bad())}s.set_read_timeout(Some(left))?;
 let mut x=[0u8;20];let n=s.read(&mut x[..20-b.len()])?;
 if n==0{break}b.extend_from_slice(&x[..n]);if b.len()>=20{return Err(bad())}
 }Ok(request(&b)?.to_string())
}
fn accept_bounded(listener:&UnixListener,limit:Duration)->io::Result<UnixStream>{
 listener.set_nonblocking(true)?;let deadline=Instant::now()+limit;
 loop{if Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"accept deadline"))}
 match listener.accept(){Ok((s,_))=>{s.set_nonblocking(false)?;return Ok(s)},Err(e)if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(e)}
 }
}
fn service()->io::Result<()>{
 // Trusted launcher supplies the 38 existing arguments, socket pathname and permitted UID.
 let mut a:Vec<String>=std::env::args().collect();if a.len()!=46||a[12]!="service"{return Err(bad())}
 let uid:u32=a[45].parse().map_err(|_|bad())?;if uid.to_string()!=a[45]{return Err(bad())}
 let path=Path::new(&a[44]);if !path.is_absolute(){return Err(bad())}
 let parent=path.parent().ok_or_else(bad)?;let m=fs::symlink_metadata(parent)?;
 if !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||fs::canonicalize(parent)?!=parent{return Err(bad())}
 // Bind fresh only; never unlink a preexisting pathname. Trusted launcher handles cleanup.
 let listener=UnixListener::bind(path)?;
 fs::set_permissions(path,fs::Permissions::from_mode(0o666))?;
 a.truncate(44);
 let mut stream=accept_bounded(&listener,Duration::from_secs(10))?;
 stream.set_write_timeout(Some(Duration::from_secs(2)))?;
 let response=(||{if peer_uid(&stream)?!=uid{return Err(bad())}a[12]=bounded(&mut stream,Duration::from_secs(2))?;execute(a)})();
 match response{Ok(msg)=>stream.write_all(msg.as_bytes())?,Err(e)=>{let _=stream.write_all(b"DENIED AUTHORITY_HOLD\n");return Err(e)}}
 Ok(())
}
fn main(){if let Err(e)=service(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod gate_tests{
 use super::*;
 #[test]fn distinct_enrollment_roles(){let a:Vec<String>=(0..44).map(|i|i.to_string()).collect();assert_eq!(a[3..9].iter().chain([&a[13],&a[18],&a[24],&a[35],&a[42]]).collect::<BTreeSet<_>>().len(),11);}
 #[test]fn mandatory_enrollment_count(){assert!(mandatory_count(9,9,0).is_ok());assert!(mandatory_count(10,9,1).is_ok());assert!(mandatory_count(10,9,0).is_err());assert!(mandatory_count(8,9,0).is_err());}
 #[test]fn enrollment_binding(){let mut a=vec!["0".repeat(64);44];let h="1".repeat(64);let m=enrollment_message(&a,9,&h,&h,&h,&h);assert_eq!(m.split('\n').count(),12);a[42]=h.clone();assert_ne!(m,enrollment_message(&a,9,&h,&h,&h,&h));}
 #[test]fn transaction_binding(){let a=vec!["0".repeat(64);41];let h="1".repeat(64);let i=intent(1,&a,&h,&h,&h,"proof");assert_eq!(i.split('\n').count(),13);assert_ne!(i,intent(1,&a,&h,&h,&h,"other"));assert_ne!(completion(1,&i),completion(2,&i));}
 #[test]fn peer_identity(){let(a,b)=UnixStream::pair().unwrap();assert_eq!(peer_uid(&a).unwrap(),unsafe{geteuid()});drop(b)}
 #[test]fn request_completion(){let(mut a,mut b)=UnixStream::pair().unwrap();b.write_all(b"checkpoint-propose\n").unwrap();b.shutdown(std::net::Shutdown::Write).unwrap();assert_eq!(bounded(&mut a,Duration::from_secs(1)).unwrap(),"checkpoint-propose")}
 #[test]fn incomplete_timeout(){let(mut a,mut b)=UnixStream::pair().unwrap();b.write_all(b"audit\n").unwrap();assert!(bounded(&mut a,Duration::from_millis(30)).is_err())}
 #[test]fn oversized_denied(){let(mut a,mut b)=UnixStream::pair().unwrap();b.write_all(&[b'x';20]).unwrap();assert!(bounded(&mut a,Duration::from_secs(1)).is_err())}
 #[test]fn accept_timeout(){let root=std::env::temp_dir().join(format!("eac003-accept-{}",std::process::id()));fs::create_dir(&root).unwrap();let p=root.join("socket");let l=UnixListener::bind(&p).unwrap();assert!(accept_bounded(&l,Duration::from_millis(30)).is_err());drop(l);fs::remove_file(p).unwrap();fs::remove_dir(root).unwrap()}
 #[test]fn broker_grammar(){
 for op in ["audit","propose","retain","checkpoint-propose","checkpoint-retain","frontier-audit","frontier-propose","frontier-retain"]{
 assert_eq!(request(format!("{op}\n").as_bytes()).unwrap(),op);}
 for b in [b"".as_slice(),b"audit",b"audit\r\n",b"retain\nretain\n",b"retain /tmp\n",b" audit\n",b"broker\n",b"audit\n\0",b"frontier-retain\nx",b"\xff\n"]{assert!(request(b).is_err());}
 }
 #[test]fn admission_boundary(){
 assert!(admission_gate("retain",4,4,Some(4)).is_ok());
 assert!(admission_gate("retain",4,4,None).is_err());
 assert!(admission_gate("retain",4,4,Some(3)).is_err());
 assert!(admission_gate("retain",4,5,Some(4)).is_err());
 assert!(admission_gate("checkpoint-retain",4,5,Some(4)).is_ok());
 assert!(admission_gate("checkpoint-retain",4,6,Some(4)).is_err());
 assert!(admission_gate("checkpoint-retain",4,5,Some(3)).is_err());
 }
 #[test]fn frontier_binding(){
 let h="1".repeat(64);let mut a=vec!["0".repeat(64);39];
 let f=frontier_message(&a,3,&h,&h,&h);
 assert_eq!(f.split('\n').count(),12);
 for i in [27,29,32,35]{a[i]=h.clone();assert_ne!(f,frontier_message(&a,3,&h,&h,&h));a[i]="0".repeat(64);}
 assert_ne!(frontier_chain_message(&f,1,&h),frontier_chain_message(&f,2,&h));
 assert_ne!(frontier_chain_message(&f,1,&h),frontier_chain_message(&f,1,&"0".repeat(64)));
 }
}
