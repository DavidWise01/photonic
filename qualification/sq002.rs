#[path="tc007_succession.rs"] mod frozen;
use std::{fs,process::Command};
fn run(args:&[&str]){assert!(Command::new("/usr/bin/openssl").args(args).status().unwrap().success());}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
#[test]fn genuine_ed25519(){
 let d=std::env::temp_dir().join(format!("sq002-fixture-{}",std::process::id()));fs::create_dir(&d).unwrap();
 let p=|n:&str|d.join(n).to_str().unwrap().to_owned();
 for n in ["a","b"]{run(&["genpkey","-algorithm","ED25519","-out",&p(n)]);run(&["pkey","-in",&p(n),"-pubout","-outform","DER","-out",&p(&format!("{n}.der"))]);}
 let k=fs::read(p("a.der")).unwrap();let other=fs::read(p("b.der")).unwrap();
 let pin=String::from_utf8(Command::new("sha256sum").arg(p("a.der")).output().unwrap().stdout).unwrap().split_whitespace().next().unwrap().to_owned();
 let c=b"fixture certificate";let mut m=b"PHOTON16-DF002-SIGNATURE-V1\nF1\n".to_vec();m.extend_from_slice(c);fs::write(p("msg"),&m).unwrap();
 run(&["pkeyutl","-sign","-inkey",&p("a"),"-rawin","-in",&p("msg"),"-out",&p("sig")]);let s=fs::read(p("sig")).unwrap();
 assert!(frozen::sq_verify(c,0,&k,&s,&pin).is_ok());
 assert!(frozen::sq_verify(b"altered",0,&k,&s,&pin).is_err());
 assert!(frozen::sq_verify(c,1,&k,&s,&pin).is_err());
 assert!(frozen::sq_verify(c,0,&other,&s,&pin).is_err());
 let mut corrupt=s.clone();corrupt[0]^=1;
 assert!(frozen::sq_verify(c,0,&k,&corrupt,&pin).is_err());
 assert!(frozen::sq_verify(c,0,&k,&s[..63],&pin).is_err());
 assert!(frozen::sq_ack(&m,&k,&s,&pin).is_ok());
 assert!(frozen::sq_ack(b"altered",&k,&s,&pin).is_err());
 assert!(frozen::sq_ack(&m,&other,&s,&pin).is_err());
 assert!(frozen::sq_ack(&m,&k,&corrupt,&pin).is_err());
 assert!(frozen::sq_ack(&m,&k,&s,&"0".repeat(64)).is_err());
 assert!(frozen::sq_ack(&m,&k,&s[..63],&pin).is_err());
 fs::remove_dir_all(d).unwrap();println!("SQ002_12_CRYPTO_ASSERTIONS_PASS");
}
