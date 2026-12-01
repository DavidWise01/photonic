#[path="../portable_mandatory.rs"]mod portable_mandatory;
use std::io::{self,BufRead};
fn main(){for line in io::stdin().lock().lines(){let line=line.expect("line");let a:Vec<_>=line.split_whitespace().collect();let n=|i:usize|a[i].parse::<u64>().expect("u64");let u=|i:usize|u32::try_from(n(i)).expect("u32");let v=match a.first().copied(){Some("g") if a.len()==10=>portable_mandatory::mh_gate(u(1),n(2),n(3),n(4),n(5),n(6),n(7),n(8),n(9)),Some("c") if a.len()==4=>portable_mandatory::mh_classify(u(1),u(2),u(3)),_=>std::process::exit(1)};println!("{v}");}}
