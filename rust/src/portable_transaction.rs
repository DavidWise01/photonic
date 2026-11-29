//! TX-006 portable deterministic transition core; host supplies SHA-256. .dlw
//! Digest must be independently computed by the host; no filesystem or authority.
#[path="persistent_identity.rs"]mod persistent_identity;
#[path="admission_history.rs"]mod admission_history;
use admission_history::History;
use std::cell::RefCell;
#[derive(Default)]struct Core{state:History,head:[u8;32],pending:Option<History>,message:Vec<u8>}
thread_local!{static CORE:RefCell<Core>=RefCell::new(Core::default());static INPUT:RefCell<[u8;256]>=RefCell::new([0;256]);static DIGEST:RefCell<[u8;32]>=RefCell::new([0;32]);}
#[no_mangle]pub extern "C" fn tx_reset(){CORE.with(|c|*c.borrow_mut()=Core::default());}
#[no_mangle]pub extern "C" fn tx_input()->*mut u8{INPUT.with(|b|b.borrow_mut().as_mut_ptr())}
#[no_mangle]pub extern "C" fn tx_digest()->*mut u8{DIGEST.with(|b|b.borrow_mut().as_mut_ptr())}
#[no_mangle]pub extern "C" fn tx_prepare(n:u32)->u32{CORE.with(|c|{let mut c=c.borrow_mut();c.pending=None;c.message.clear();if n==0||n>256{return 0}
 INPUT.with(|b|{let b=b.borrow();let Ok(line)=std::str::from_utf8(&b[..n as usize])else{return 0};let mut candidate=c.state.clone();if candidate.apply(line).is_err(){return 0}
 let mut message=b"PHOTON16-TX001-V1\0".to_vec();for x in c.head{message.extend_from_slice(format!("{x:02x}").as_bytes());}message.extend_from_slice(line.as_bytes());c.message=message;c.pending=Some(candidate);c.message.len() as u32})})}
#[no_mangle]pub extern "C" fn tx_message()->*const u8{CORE.with(|c|c.borrow().message.as_ptr())}
#[no_mangle]pub extern "C" fn tx_commit()->u32{CORE.with(|c|{let mut c=c.borrow_mut();let Some(next)=c.pending.take()else{return 0};c.state=next;c.head=DIGEST.with(|d|*d.borrow());1})}
#[no_mangle]pub extern "C" fn tx_metric(k:u32)->u64{CORE.with(|c|{let c=c.borrow();match k{0=>c.state.records,1=>c.state.reserved,2=>c.state.admitted as u64,3=>c.state.returned as u64,4=>c.state.epoch,5=>c.state.allocation,_=>0}})}
#[no_mangle]pub extern "C" fn tx_head_byte(i:u32)->u32{CORE.with(|c|c.borrow().head.get(i as usize).copied().unwrap_or(0) as u32)}
