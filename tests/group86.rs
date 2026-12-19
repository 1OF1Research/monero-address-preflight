use std::process::{Command,Stdio};
use std::fs::File;
const MAIN:&str="42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
const SUB:&str="84QRUYawRNrU3NN1VpFRndSukeyEb3Xpv8qZjjsoJZnTYpDYceuUTpog13D7qPxpviS7J29bSgSkR11hFFoXWk2yNdsR9WF";
const INTEG:&str="4Ljin4CrSNHKi7Eiyd5XuyKRVMGVZz1Rqb9ZTyGApXW5d1aT7UBDZ89ewmnWFkzJ5wPd2SFbn313vCT8a4E2Qf4KbaTH6MnpXSn88oBX35";
fn run(a:&[&str])->(i32,String,String){let o=Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).args(a).output().unwrap();
(o.status.code().unwrap_or(-1),String::from_utf8_lossy(&o.stdout).into_owned(),String::from_utf8_lossy(&o.stderr).into_owned())}
#[test] fn address_classes_and_mutations(){
 assert_eq!(run(&[MAIN,"--net","mainnet"]).0,0);
 let s=run(&[SUB,"--net","mainnet"]); assert_eq!(s.0,0); assert!(s.1.contains("\"subaddress\":true"));
 let i=run(&[INTEG,"--net","mainnet"]); assert_eq!(i.0,0);
 assert!(i.1.contains("\"integrated\":true")&&!i.1.contains("\"payment_id\":null"),"{}",i.1);
 for a in [vec![SUB,"--net","testnet"],vec![INTEG,"--net","stagenet"]] {assert_eq!(run(&a).0,1);}
 // checksum-region and body-region single-char swaps, truncations, extension
 let mut cases=vec![];
 for pos in [0usize,40,88,94] {let mut c:Vec<u8>=MAIN.bytes().collect();
   c[pos]=if c[pos]==b'1'{b'2'}else{b'1'}; cases.push(String::from_utf8(c).unwrap());}
 cases.push(MAIN[..94].into()); cases.push(format!("{MAIN}1"));
 cases.push(INTEG[..95].into()); cases.push(INTEG[..105].into()); cases.push(format!("{INTEG}1"));
 cases.push(format!("{}\u{e9}",&MAIN[..93])); // 95 bytes, non-ASCII
 cases.push(format!("\u{ff14}{}",&MAIN[3..])); // fullwidth homoglyph, 95 bytes
 for c in &cases {assert_eq!(run(&[c,"--any"]).0,1,"accepted {c:?}");}
}
#[test] fn json_one_clean_line_for_every_bad_ascii(){
 const ALPHA:&str="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
 for b in 1u8..=127 { if ALPHA.as_bytes().contains(&b){continue}
   let mut c=MAIN.as_bytes().to_vec(); c[10]=b;
   let s=String::from_utf8(c).unwrap(); let (code,out,_)=run(&[&s,"--any"]);
   assert_eq!(code,1,"byte {b}");
   assert!(out.ends_with('\n')&&out[..out.len()-1].bytes().all(|x|(0x20..0x7f).contains(&x)),"byte {b}: {out:?}");
 }
}
#[test] fn stderr_never_echoes_controls(){
 for a in [vec!["-\u{1b}[31m\nFAKE-VALID"],vec![MAIN,"--net","x\u{1b}[31m\nFAKE-VALID"]] {
   let (code,_,err)=run(&a); assert_eq!(code,2);
   assert!(!err.contains('\u{1b}')&&err.trim_end_matches('\n').lines().count()==1,"{err:?}");
 }
}
#[test] fn output_failure_is_exit_2_not_panic(){
 let full=||Stdio::from(File::options().write(true).open("/dev/full").unwrap());
 let o=Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).args([MAIN,"--any"]).stdout(full()).output().unwrap();
 assert_eq!(o.status.code(),Some(2),"stdout /dev/full");
 let o=Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).stderr(full()).output().unwrap();
 assert_eq!(o.status.code(),Some(2),"stderr /dev/full");
}
