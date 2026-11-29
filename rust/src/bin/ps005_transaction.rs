#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../session_reset_fence.rs"]mod session_reset_fence;
#[path="../session_transaction.rs"]mod session_transaction;
fn main(){let mut args=std::env::args().skip(1);let root=args.next().unwrap();let root=std::path::Path::new(&root);let interrupt=args.next().unwrap().parse::<u8>().unwrap();let result=session_transaction::Transaction::begin(root,interrupt).and_then(|t|{let epoch=t.session.epoch();t.close(root)?;Ok(epoch)});match result{Ok(e)=>println!("{e}"),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}}
