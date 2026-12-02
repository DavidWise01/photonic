//! PB-004 bound publication acknowledgment; historical executables remain outside boundary. .dlw
#[path="../derived_transaction_inventory.rs"]mod inventory;
#[path="../transaction_retention.rs"]mod retention;
#[path="../custody_lock.rs"]mod custody_lock;
#[path="../witness_admission.rs"]mod witness;
#[path="../external_admission.rs"]mod external;
use std::{fs,io::{self,Read,Write},path::Path};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"guarded commitment denied")}
fn read(p:&Path,cap:u64)->io::Result<String>{let m=fs::symlink_metadata(p)?;if !m.is_file()||m.len()>cap{return Err(bad())}let mut s=String::new();fs::File::open(p)?.take(cap+1).read_to_string(&mut s)?;if s.len() as u64!=m.len(){return Err(bad())}Ok(s)}
fn save(p:&Path,s:&str)->io::Result<()>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(s.as_bytes())?;f.sync_all()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn num(s:&str)->io::Result<u64>{let n:u64=s.parse().map_err(|_|bad())?;if n.to_string()!=s{return Err(bad())}Ok(n)}
fn verify(root:&Path,file:&Path,pin:&str,current:u64)->io::Result<(u64,String)>{
 let checkpoint=read(file,1024)?;if inventory::hash("PHOTON16-SC001-CHECKPOINT",&checkpoint)!=pin{return Err(bad())}
 let c:Vec<_>=checkpoint.split('\n').collect();if c.len()!=7||c[0]!="SC001-CHECKPOINT-V1"||!digest(c[1])||!digest(c[3])||!digest(c[4])||!c[6].is_empty(){return Err(bad())}
 let k=num(c[2])?;if k>current{return Err(bad())}
 let mut state=format!("ST002-STATE-V1\n0\n{}\n","0".repeat(64));let mut retained=0u64;let mut commitments=String::new();
 // Full current scan already validates all records under the same cooperative lock.
 // Reconstruct the clean historical prefix without changing the state pointer.
 for seq in 1..=k{
 let intent=read(&root.join(format!("observation-{seq:020}")),1280)?;
 let p:Vec<_>=intent.split('\n').collect();if p.len()!=11||p[0]!="ST002-INTENT-V1"||!digest(p[2])||!digest(p[6]){return Err(bad())}
 let marker=read(&root.join(format!("used-{}",p[6])),100)?;
 let ip=inventory::hash("PHOTON16-ST002-INTENT",&intent);
 if marker!=format!("ST003-USED-V1\n{seq}\n{ip}\n"){return Err(bad())}
 retained=retained.checked_add(intent.len() as u64+marker.len() as u64).ok_or_else(bad)?;
 commitments.push_str(&format!("{seq} {ip}\n"));state=format!("ST002-STATE-V1\n{seq}\n{}\n",p[2]);
 }
 retained=retained.checked_add(state.len() as u64).ok_or_else(bad)?;
 let sp=inventory::hash("PHOTON16-ST002-STATE",&state);
 let iv=inventory::hash("PHOTON16-SA001-INVENTORY",&format!("{sp}\n{k}\n{retained}\n0\n-\n{commitments}"));
 if sp!=c[3]||iv!=c[4]||retained!=num(c[5])?{return Err(bad())}

 Ok((k,c[1].to_string()))
}
fn run()->io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=32{return Err(bad())}
 let root=Path::new(&a[1]);
 let custody=Path::new(&a[6]);let r=fs::canonicalize(root)?;let c=fs::canonicalize(custody)?;if r.starts_with(&c)||c.starts_with(&r){return Err(bad())}
 let dirs:Vec<_>=a[18..21].iter().map(fs::canonicalize).collect::<io::Result<_>>()?;
 let mut sorted=vec![r.clone(),c.clone()];sorted.extend(dirs.clone());let er=fs::canonicalize(&a[21])?;sorted.push(er.clone());sorted.sort();
 for i in 0..sorted.len(){for j in i+1..sorted.len(){if sorted[j].starts_with(&sorted[i])||sorted[i].starts_with(&sorted[j]){return Err(bad())}}}
 let mut locks=Vec::new();for d in &sorted{locks.push(custody_lock::CustodyLock::acquire(d)?);}
 match fs::symlink_metadata(custody.join("highwater.pending")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 match fs::symlink_metadata(custody.join("witness.pending")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 match fs::symlink_metadata(custody.join("commit.pending")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 let i=inventory::scan(root)?;if i.staged==0{return Err(bad())}
 let (k,_)=verify(root,Path::new(&a[4]),&a[5],i.records)?;if k!=i.records{return Err(bad())}
 if read(&custody.join("highwater"),256)?!=format!("SC005-HIGHWATER-V1\n{k}\n{}\n",a[5]){return Err(bad())}
 let pending=root.join("intent.pending");let intent=read(&pending,1280)?;if intent.len() as u64!=i.staged{return Err(bad())}
 let ip=inventory::hash("PHOTON16-ST002-INTENT",&intent);
 let (d,peak)=retention::admit(i.retained,i.staged,i.records,i.staged);if d!=retention::Decision::Admit{return Err(bad())}
 let envelope=format!("SA002-RESERVATION-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",i.state_pin,i.inventory_pin,ip,i.retained,i.staged,i.records,retention::MAX_BYTES,retention::MAX_RECORDS,peak);
 let rp=inventory::hash("PHOTON16-SA002-RESERVATION",&envelope);
 let reservation=Path::new(&a[2]);if fs::canonicalize(reservation)?.starts_with(fs::canonicalize(root)?)||rp!=a[3]||read(reservation,1024)?!=envelope{return Err(bad())}
 // Reconstruct publication fields from already validated canonical intent.
 let p:Vec<_>=intent.split('\n').collect();if p.len()!=11{return Err(bad())}
 let bp=p[2];let nonce=p[6];let seq=i.records.checked_add(1).ok_or_else(bad)?;
 let successor=format!("ST002-STATE-V1\n{seq}\n{bp}\n");
 let marker=format!("ST003-USED-V1\n{seq}\n{ip}\n");
 if marker.len()>100||successor.len()>101{return Err(bad())}
 let evidence=root.join(format!("observation-{seq:020}"));let used=root.join(format!("used-{nonce}"));let next=root.join("state.pending");
 for p in [&evidence,&used,&next]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 // Compute the exact next clean checkpoint before any publication.
 let mut commitments=String::new();
 for n in 1..=i.records{
 let old=read(&root.join(format!("observation-{n:020}")),1280)?;
 commitments.push_str(&format!("{n} {}\n",inventory::hash("PHOTON16-ST002-INTENT",&old)));
 }
 commitments.push_str(&format!("{seq} {ip}\n"));
 let old_state=read(&root.join("state"),256)?;
 let retained=i.retained.checked_sub(old_state.len() as u64).and_then(|v|v.checked_add((successor.len()+intent.len()+marker.len()) as u64)).ok_or_else(bad)?;
 let sp=inventory::hash("PHOTON16-ST002-STATE",&successor);
 let iv=inventory::hash("PHOTON16-SA001-INVENTORY",&format!("{sp}\n{seq}\n{retained}\n0\n-\n{commitments}"));
 let checkpoint=format!("SC001-CHECKPOINT-V1\n{}\n{seq}\n{sp}\n{iv}\n{retained}\n",a[5]);
 let cp=inventory::hash("PHOTON16-SC001-CHECKPOINT",&checkpoint);
 let journal=format!("MH002-COMMIT-V1\n{k}\n{}\n{seq}\n{cp}\n{ip}\n{rp}\n{sp}\n{iv}\n{retained}\n",a[5]);
 let receipt=custody.join(format!("transition-{seq:020}"));
 let cpfile=custody.join(format!("checkpoint-{seq:020}"));
 let jpending=custody.join("commit.pending");
 let hpending=custody.join("highwater.pending");
 for p in [&receipt,&cpfile]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 // WC-004 arguments: original six, envelope path, envelope pin, nine key/signature/pin fields, three witness dirs.
 let mut wa=vec!["wc004".to_string(),a[7].clone(),cp.clone(),a[5].clone(),ip.clone(),seq.to_string(),a[8].clone()];wa.extend_from_slice(&a[9..18]);
 let (ep,wn,proof)=witness::validate(&wa,&dirs,seq,&cp,&a[5],&ip,&rp)?;
 // External arguments: directory, anchor file, domain, predecessor pin, anchor pin, receipt file, challenge, key file, key pin, signature file. Receipt pin is fixed by retained acceptance.
 let domain=&a[23];let prev=&a[24];let ap=&a[25];let q=&a[27];let kp=&a[29];
 if ![prev,ap,q,kp].iter().all(|x|digest(x)){return Err(bad())}
 let accepted=read(&er.join(format!("accepted-{seq:020}")),1024)?;
 let ac:Vec<_>=accepted.split('\n').collect();
 if ac.len()!=6||ac[0]!="EA003-ACCEPTED-V1"||ac[1]!=ap||!digest(ac[2])||ac[3]!=q||!ac[5].is_empty(){return Err(bad())}
 let now=num(ac[4])?;let arp=ac[2];
 if read(&er.join("highwater"),1024)?!=format!("EA003-HIGHWATER-V1\n{domain}\n{kp}\n{seq}\n{ap}\n{now}\n")||read(&er.join(format!("used-{q}")),1024)?!=format!("EA003-CONSUMED-V1\n{q}\n{arp}\n{now}\n"){return Err(bad())}
 let issued=read(&er.join(format!("issued-{q}")),1024)?;let v:Vec<_>=issued.split('\n').collect();
 if v.len()!=10||v[0]!="EA003-CHALLENGE-V1"||v[1]!=domain||v[2]!=kp||v[3]!=seq.to_string()||v[4]!=prev||v[5]!=q||v[6]!=ap||!v[9].is_empty(){return Err(bad())}
 let start=num(v[7])?;let end=num(v[8])?;if start>end||end-start>360||now<start||now>end{return Err(bad())}
 for p in [er.join("highwater.pending"),custody.join("external.pending"),custody.join(format!("external-{seq:020}"))]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 if seq>1{let prior=read(&custody.join(format!("external-{:020}",seq-1)),1024)?;let z:Vec<_>=prior.split('\n').collect();if z.len()!=7||z[0]!="EA004-BINDING-V1"||z[1]!=k.to_string()||z[2]!=prev||z[5]!=kp||!z[6].is_empty(){return Err(bad())}}
 let ea=vec!["ea004".to_string(),a[22].clone(),domain.clone(),seq.to_string(),cp.clone(),ep.clone(),prev.clone(),ap.clone(),a[26].clone(),q.clone(),a[28].clone(),kp.clone(),a[30].clone(),arp.to_string()];
 external::validate(&ea)?;
 let eb=format!("EA004-BINDING-V1\n{seq}\n{ap}\n{arp}\n{q}\n{kp}\n");
 let wp=custody.join("witness.pending");let wr=custody.join(format!("witness-{seq:020}"));
 for p in [&wp,&wr,&custody.join(format!("witness-proof-{seq:020}"))]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 // Reconstruct exact publication reservation under all six locks.
 let previous=if seq==1{"0".repeat(64)}else{
 let old=read(&er.join(format!("publication-reserved-{:020}",seq-1)),1024)?;
 let p=inventory::hash("PHOTON16-PB001-PUBLICATION",&old);
 if read(&er.join(format!("publication-consumed-{:020}",seq-1)),1024)?!=format!("PB003-CONSUMED-V1\n{}\n{p}\n",seq-1){return Err(bad())}p};
 let pubenv=format!("PB001-PUBLICATION-V1\n{domain}\n{seq}\n{ap}\n{arp}\n{rp}\n{ip}\n{cp}\n{ep}\n{previous}\n");
 let pp=inventory::hash("PHOTON16-PB001-PUBLICATION",&pubenv);
 if pp!=a[31]||read(&er.join(format!("publication-reserved-{seq:020}")),1024)?!=pubenv{return Err(bad())}
 let ph=er.join("publication-highwater");let phnext=er.join("publication-highwater.pending");let ack=er.join(format!("publication-acknowledged-{seq:020}"));
 if read(&ph,1024)?!=format!("PB004-HIGHWATER-V1\n{k}\n{previous}\n{}\n",a[5]){return Err(bad())}
 if k>0{if read(&er.join(format!("publication-acknowledged-{k:020}")),1024)?!=format!("PB004-ACK-V1\n{k}\n{previous}\n{}\n",a[5]){return Err(bad())}}
 for p in [&phnext,&ack]{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}}
 let pc=er.join(format!("publication-consumed-{seq:020}"));
 match fs::symlink_metadata(&pc){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
 // First durable mutation: consumption blocks replay even if subsequent publication fails.
 save(&pc,&format!("PB003-CONSUMED-V1\n{seq}\n{pp}\n"))?;fs::File::open(&er)?.sync_all()?;
 let binding=format!("WC004-BINDING-V1\n{seq}\n{cp}\n{ip}\n{rp}\n{ep}\n");
 save(&custody.join("external.pending"),&eb)?;fs::File::open(custody)?.sync_all()?;
 save(&wp,&binding)?;fs::File::open(custody)?.sync_all()?;
 // Persist exact authenticated envelope and binary key/signature bytes as canonical hex.
 let proofname=custody.join(format!("witness-proof-{seq:020}"));
 let mut archive=String::from("WC004-PROOF-V1\n");for item in &proof{for byte in item{archive.push_str(&format!("{byte:02x}"));}archive.push('\n');}
 save(&proofname,&archive)?;fs::File::open(custody)?.sync_all()?;
 for i in 0..3{save(&dirs[i].join("highwater.pending"),&wn[i])?;fs::File::open(&dirs[i])?.sync_all()?;}
 save(&jpending,&journal)?;fs::File::open(custody)?.sync_all()?;
 save(&cpfile,&checkpoint)?;
 save(&hpending,&format!("SC005-HIGHWATER-V1\n{seq}\n{cp}\n"))?;
 fs::File::open(custody)?.sync_all()?;
 save(&evidence,&intent)?;save(&used,&marker)?;save(&next,&successor)?;fs::File::open(root)?.sync_all()?;
 fs::rename(&next,root.join("state"))?;fs::File::open(root)?.sync_all()?;
 fs::remove_file(&pending)?;fs::File::open(root)?.sync_all()?;
 let final_i=inventory::scan(root)?;
 if final_i.staged!=0||final_i.records!=seq||final_i.state_pin!=sp||final_i.inventory_pin!=iv||final_i.retained!=retained{return Err(bad())}
 fs::rename(&hpending,custody.join("highwater"))?;fs::File::open(custody)?.sync_all()?;
 // Retain the journal under its immutable per-sequence name; never overwrite.
 fs::hard_link(&jpending,&receipt)?;fs::File::open(custody)?.sync_all()?;
 fs::remove_file(&jpending)?;fs::File::open(custody)?.sync_all()?;
 for i in 0..3{save(&dirs[i].join(format!("accepted-{seq:020}")),&wn[i])?;fs::File::open(&dirs[i])?.sync_all()?;}
 for d in &dirs{fs::rename(d.join("highwater.pending"),d.join("highwater"))?;fs::File::open(d)?.sync_all()?;}
 save(&wr,&binding)?;fs::File::open(custody)?.sync_all()?;fs::remove_file(&wp)?;fs::File::open(custody)?.sync_all()?;
 save(&custody.join(format!("external-{seq:020}")),&eb)?;fs::File::open(custody)?.sync_all()?;fs::remove_file(custody.join("external.pending"))?;fs::File::open(custody)?.sync_all()?;
 // Acknowledge only after the inherited publication path completes.
 if read(&root.join("state"),256)?!=successor||read(&custody.join("highwater"),256)?!=format!("SC005-HIGHWATER-V1\n{seq}\n{cp}\n"){return Err(bad())}
 for i in 0..3{if read(&dirs[i].join("highwater"),1024)?!=wn[i]{return Err(bad())}}
 save(&ack,&format!("PB004-ACK-V1\n{seq}\n{pp}\n{cp}\n"))?;fs::File::open(&er)?.sync_all()?;
 save(&phnext,&format!("PB004-HIGHWATER-V1\n{seq}\n{pp}\n{cp}\n"))?;fs::File::open(&er)?.sync_all()?;
 fs::rename(&phnext,&ph)?;fs::File::open(&er)?.sync_all()?;
 println!("PUBLICATION_ACKNOWLEDGED_COMMIT {seq} {sp} CHECKPOINT {cp} RESERVATION {rp} WITNESS {ep} EXTERNAL {ap} PUBLICATION {pp} PEAK {peak} RECOVERY_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
