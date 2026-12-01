#[path="../derived_transaction_inventory.rs"]mod derived_transaction_inventory;
#[path="../custody_lock.rs"]mod custody_lock;
use std::{io,path::Path};
fn run()->io::Result<()>{let a:Vec<_>=std::env::args().collect();if a.len()!=2{return Err(io::Error::new(io::ErrorKind::InvalidInput,"root required"))}let root=Path::new(&a[1]);let _lock=custody_lock::CustodyLock::acquire(root)?;let i=derived_transaction_inventory::scan(root)?;println!("INVENTORY {} {} {} {} {} LOCAL_COOPERATIVE_ONLY AUTHORITY_HOLD",i.retained,i.staged,i.records,i.state_pin,i.inventory_pin);Ok(())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
