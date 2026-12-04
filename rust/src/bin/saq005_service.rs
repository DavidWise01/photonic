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
fn execute(a:Vec<String>)->io::Result<String>{
 // ITA001 args, evidence/signing/certificate/checkpoint dirs, E1/E2/E3 pins, anchor pin, checkpoint head
 if a.len()!=31{return Err(bad())}
 let pins=&a[6..9];let ack=&a[9];let recipient=&a[10];let pin=&a[15];
 if !a[5..11].iter().all(|p|digest(p))||a[6..11].iter().collect::<BTreeSet<_>>().len()!=5||!digest(pin)||a[6..11].contains(pin)||!digest(&a[20])||!digest(&a[21]){return Err(bad())}
 let mut roots:Vec<_>=a[1..5].iter().map(fs::canonicalize).collect::<io::Result<_>>()?;roots.push(fs::canonicalize(&a[19])?);for p in &a[22..26]{roots.push(fs::canonicalize(p)?);}
 for i in 0..9{for j in i+1..9{if roots[i].starts_with(&roots[j])||roots[j].starts_with(&roots[i]){return Err(bad())}}}
 let _s=custody_lock::CustodyLock::acquire(&roots[0])?;let _c=custody_lock::CustodyLock::acquire(&roots[1])?;let _a=custody_lock::CustodyLock::acquire(&roots[2])?;let _t=custody_lock::CustodyLock::acquire(&roots[3])?;let _r=custody_lock::CustodyLock::acquire(&roots[4])?;
 let _e=custody_lock::CustodyLock::acquire(&roots[5])?;let _ds=custody_lock::CustodyLock::acquire(&roots[6])?;let _dc=custody_lock::CustodyLock::acquire(&roots[7])?;let _f=custody_lock::CustodyLock::acquire(&roots[8])?;
 let all:Vec<String>=a[6..11].iter().chain([pin]).chain(a[26..29].iter()).cloned().collect();
 let anchor=&a[29];
 // The latest checkpoint digest is supplied separately as argument 30.
 if !all.iter().all(|p|digest(p))||!digest(anchor)||!digest(&a[30])||all.iter().chain([anchor]).collect::<BTreeSet<_>>().len()!=10{return Err(bad())}
 let (n,head,prev)=registry(&roots[4],&a[20],pins,ack,recipient,pin)?;
 if prev!=a[21]||head!=a[5]{return Err(bad())}
 distributed_gate(&roots[4],&roots[5],&roots[6],&roots[7],&roots[8],&a[20],n,&all,anchor,&a[30])?;
 let keys:Vec<Vec<u8>>=a[11..14].iter().map(|p|read(Path::new(p),44)).collect::<io::Result<_>>()?;
 for (i,k) in keys.iter().enumerate(){if k.len()!=44||hash(k)!=pins[i]{return Err(bad())}}
 let (_,h,body)=terminal(&roots[0],&roots[1],&roots[2],&roots[3],pins,ack,recipient,&keys)?;
 if a[18]=="audit"{if h!=head{return Err(bad())}return Ok(format!("REGISTRY {n} {head} {prev} AUTHORITY_HOLD\n"))}
 let old=read(Path::new(&a[14]),1100000)?;if hash(&old)!=head||h==head||n>=1024{return Err(bad())}
 let o=snapshot(std::str::from_utf8(&old).map_err(|_|bad())?,pins,ack,recipient)?;let x=snapshot(&body,pins,ack,recipient)?;
 if !monotonic(&o,&x){return Err(bad())}
 let m=format!("PHOTON16-TC007-SUCCESSION-V1\n{head}\n{h}\n{}\n{}\n",o.len(),x.len());
 if a[18]=="propose"{return Ok(m)}if a[18]!="retain"{return Err(bad())}
 let k=read(Path::new(&a[16]),44)?;let sig=read(Path::new(&a[17]),64)?;ack_verify(m.as_bytes(),&k,&sig,pin)?;
 let b=format!("ITA001-REGISTRY-V1\n{}\n{prev}\n{}\n{}\n{}\n{}\n{}\n",n+1,hex(&old),hex(body.as_bytes()),hex(m.as_bytes()),hex(&k),hex(&sig));
 if b.len()>4400000{return Err(bad())}let path=roots[4].join(format!("succession-{}",n+1));
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&path)?;f.write_all(b.as_bytes())?;f.sync_all()?;fs::File::open(&roots[4])?.sync_all()?;
 if read(&path,4400000)?!=b.as_bytes()||registry(&roots[4],&a[20],pins,ack,recipient,pin)?!=(n+1,h.clone(),hash(b.as_bytes())){return Err(bad())}
 Ok(format!("RETAINED {} {h} {} AUTHORITY_HOLD\n",n+1,hash(b.as_bytes())))
}


use std::os::unix::{net::{UnixListener,UnixStream},io::AsRawFd,fs::{PermissionsExt,MetadataExt}};
use std::time::{Duration,Instant};
#[repr(C)]struct Ucred{pid:i32,uid:u32,gid:u32}
extern "C"{fn getsockopt(fd:i32,level:i32,optname:i32,optval:*mut std::ffi::c_void,optlen:*mut u32)->i32;fn geteuid()->u32;}
fn peer_uid(s:&UnixStream)->io::Result<u32>{
 let mut c=Ucred{pid:0,uid:0,gid:0};let mut len=std::mem::size_of::<Ucred>() as u32;
 // Linux SOL_SOCKET=1, SO_PEERCRED=17.
 let rc=unsafe{getsockopt(s.as_raw_fd(),1,17,(&mut c as *mut Ucred).cast(),&mut len)};
 if rc!=0{return Err(io::Error::last_os_error())}if len!=std::mem::size_of::<Ucred>() as u32{return Err(bad())}Ok(c.uid)
}
fn request(line:&str)->io::Result<&str>{match line{"audit\n"=>Ok("audit"),"propose\n"=>Ok("propose"),"retain\n"=>Ok("retain"),_=>Err(bad())}}
fn bounded(s:&mut UnixStream,limit:Duration)->io::Result<String>{
 let deadline=Instant::now()+limit;let mut b=Vec::new();
 loop{let left=deadline.checked_duration_since(Instant::now()).ok_or_else(bad)?;
 if left.is_zero(){return Err(bad())}s.set_read_timeout(Some(left))?;
 let mut x=[0u8;17];let n=s.read(&mut x[..17-b.len()])?;
 if n==0{break}b.extend_from_slice(&x[..n]);if b.len()>=17{return Err(bad())}
 }
 Ok(request(std::str::from_utf8(&b).map_err(|_|bad())?)?.to_string())
}
fn run()->io::Result<()>{
 // Trusted launcher provides the 30 existing arguments, then socket path and permitted UID.
 let mut a:Vec<String>=std::env::args().collect();if a.len()!=33||a[18]!="service"{return Err(bad())}
 let uid:u32=a[32].parse().map_err(|_|bad())?;if uid.to_string()!=a[32]{return Err(bad())}
 let path=Path::new(&a[31]);if !path.is_absolute(){return Err(bad())}
 let parent=path.parent().ok_or_else(bad)?;
 let m=fs::symlink_metadata(parent)?;
 if !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||fs::canonicalize(parent)?!=parent{return Err(bad())}
 // Bind only a fresh pathname; never remove an existing socket or arbitrary path.
 let listener=UnixListener::bind(path)?;
 fs::set_permissions(path,fs::Permissions::from_mode(0o666))?;
 a.truncate(31);
 let (mut stream,_)=listener.accept()?;
 stream.set_write_timeout(Some(Duration::from_secs(2)))?;
 let response=(||{if peer_uid(&stream)?!=uid{return Err(bad())}
 a[18]=bounded(&mut stream,Duration::from_secs(2))?;execute(a)})();
 match response{Ok(msg)=>stream.write_all(msg.as_bytes())?,Err(e)=>{let _=stream.write_all(b"DENIED AUTHORITY_HOLD\n");return Err(e)}}
 // Lifecycle cleanup is the trusted launcher's responsibility.
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e} AUTHORITY_HOLD");std::process::exit(1)}}
#[cfg(test)]mod transport_tests{
 use super::*;
 #[test]fn peer_identity(){let (a,b)=UnixStream::pair().unwrap();assert_eq!(peer_uid(&a).unwrap(),unsafe{geteuid()});drop(b)}
 #[test]fn request_completion(){let (mut a,mut b)=UnixStream::pair().unwrap();b.write_all(b"audit\n").unwrap();b.shutdown(std::net::Shutdown::Write).unwrap();assert_eq!(bounded(&mut a,Duration::from_secs(1)).unwrap(),"audit")}
 #[test]fn incomplete_timeout(){let (mut a,mut b)=UnixStream::pair().unwrap();b.write_all(b"audit\n").unwrap();assert!(bounded(&mut a,Duration::from_millis(30)).is_err())}
 #[test]fn oversized_denied(){let (mut a,mut b)=UnixStream::pair().unwrap();b.write_all(&[b'x';17]).unwrap();assert!(bounded(&mut a,Duration::from_secs(1)).is_err())}
}
