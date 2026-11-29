#[path="../signed_resource_checkpoint.rs"]mod signed_resource_checkpoint;
#[path="../witness_adjudication.rs"]mod witness_adjudication;
use witness_adjudication::{Witness,ROLES};
fn run()->std::io::Result<()>{
 let a:Vec<_>=std::env::args().collect();if a.len()!=14{return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"archive epoch count head then three id/key/envelope triples"))}
 let roster=std::array::from_fn(|i|Witness{id:a[5+i*3].clone(),role:ROLES[i].into(),key:a[6+i*3].clone().into(),envelope:a[7+i*3].clone().into()});
 witness_adjudication::adjudicate(&roster,&a[1],a[2].parse().map_err(std::io::Error::other)?,a[3].parse().map_err(std::io::Error::other)?,&a[4])?;
 println!("THREE_DISTINCT_KEYS SIGNATURES_VALID INDEPENDENCE_UNVERIFIED AUTHORITY_HOLD");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
