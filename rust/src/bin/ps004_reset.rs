#[path="../persistent_identity.rs"]mod persistent_identity;
#[path="../bounded_resource_history.rs"]mod bounded_resource_history;
#[path="../session_reset_fence.rs"]mod session_reset_fence;
fn main(){let root=std::env::args().nth(1).unwrap();match session_reset_fence::claim(std::path::Path::new(&root)){Ok(s)=>println!("{}",s.epoch()),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}}
