from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old))
 s=s.replace(old,new)
replace("fn run()->io::Result<()>{",'''fn sq004(point:&str){
 if std::env::var("SQ004_KILL").ok().as_deref()==Some(point){
  unsafe { extern "C" { fn kill(pid:i32,sig:i32)->i32; } kill(std::process::id() as i32,9); }
  std::process::abort();
 }
}
fn run()->io::Result<()>{''')
replace(' reserve(&sr,&c,i,&pins[i])?;', ' sq004("before_reserve"); reserve(&sr,&c,i,&pins[i])?; sq004("after_reserve");')
replace(' let next=frontier(&sr)?;\n print!("{}",acknowledgment', ' sq004("after_prepare_verify"); let next=frontier(&sr)?;\n print!("{}",acknowledgment')
replace('fs::File::open(&sr)?.sync_all()?;sig},','fs::File::open(&sr)?.sync_all()?;sq004("after_signature");sig},')
replace('ack_verify(msg.as_bytes(),&ak,&asig,&a[12])?;', 'ack_verify(msg.as_bytes(),&ak,&asig,&a[12])?;sq004("after_ack");')
replace('open(&consumed)?;', 'open(&consumed)?;sq004("after_marker_create");')
replace('fs::File::open(&cr)?.sync_all()?;', 'fs::File::open(&cr)?.sync_all()?;sq004("after_marker_sync");')
replace('let mut out=io::stdout().lock();','sq004("before_output");let mut out=io::stdout().lock();')
p.write_text(s)
