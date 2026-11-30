//! AM-006 complete SI003 envelope replay; bounded identity capacity; no persistence. .dlw
#[path="portable_sha256.rs"]mod portable_sha256;
#[path="persistent_identity.rs"]mod persistent_identity;
#[path="admission_history.rs"]mod admission_history;
use admission_history::History;
use std::{cell::RefCell,collections::BTreeSet};
const CAP:usize=1024;
#[derive(Default)]struct Core{state:History,head:[u8;32],ids:BTreeSet<String>,active:[Option<String>;3]}
thread_local!{static CORE:RefCell<Core>=RefCell::new(Core::default());static INPUT:RefCell<[u8;453]>=RefCell::new([0;453]);}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
impl Core{fn apply(&mut self,s:&str)->Option<()>{
 let(header,body)=s.split_once('\n')?;let(id,line)=body.split_once('\n')?;
 if id.is_empty()||id.len()>64||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')||line.len()>256{return None}
 let prev=hex(&self.head);let next=portable_sha256::sha256(format!("PHOTON16-SI003-V1\0{prev}{body}").as_bytes());if header!=format!("{prev} {}",hex(&next)){return None}
 let p:Vec<_>=line.split_whitespace().collect();if p.len()!=7{return None}let w:usize=p[4].parse().ok()?;if w>=3{return None}
 let admission=p[1]=="A";if admission{if self.ids.len()>=CAP||self.ids.contains(id){return None}let bytes=p[6].parse().ok()?;let epoch:u64=p[2].parse().ok()?;let mut key=self.state.propose(w as u8,bytes).ok()?;if epoch>self.state.epoch.max(1){if self.state.active()!=0||Some(epoch)!=self.state.epoch.checked_add(1){return None}key.epoch=epoch;key.allocation=1;key.generation=1;}let seq=self.state.records.checked_add(1)?;if line!=format!("{seq} A {} {} {} {} {bytes}\n",key.epoch,key.allocation,key.worker,key.generation){return None}}
 else if !["C","O","R"].contains(&p[1])||self.active[w].as_deref()!=Some(id){return None}
 let mut state=self.state.clone();state.apply(line).ok()?;if admission{self.ids.insert(id.into());self.active[w]=Some(id.into());}else if p[1]=="R"{self.active[w]=None;}self.state=state;self.head=next;Some(())
}}
#[no_mangle]pub extern "C" fn am_reset(){CORE.with(|c|*c.borrow_mut()=Core::default())}
#[no_mangle]pub extern "C" fn am_input()->*mut u8{INPUT.with(|b|b.borrow_mut().as_mut_ptr())}
#[no_mangle]pub extern "C" fn am_apply(n:u32)->u32{if n==0||n>452{return 0}INPUT.with(|b|{let b=b.borrow();let Ok(s)=std::str::from_utf8(&b[..n as usize])else{return 0};CORE.with(|c|c.borrow_mut().apply(s).is_some() as u32)})}
#[no_mangle]pub extern "C" fn am_metric(k:u32)->u64{CORE.with(|c|{let c=c.borrow();match k{0=>c.state.records,1=>c.state.reserved,2=>c.state.epoch,3=>c.ids.len() as u64,_=>0}})}
#[no_mangle]pub extern "C" fn am_head(i:u32)->u32{CORE.with(|c|c.borrow().head.get(i as usize).copied().unwrap_or(0) as u32)}
