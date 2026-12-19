use std::process::Command;
#[cfg(unix)] use std::os::unix::ffi::OsStringExt;
const MAIN:&str="42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
fn run(a:&[&str])->(i32,String){let o=Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).args(a).output().unwrap();(o.status.code().unwrap_or(-1),String::from_utf8_lossy(&o.stdout).into_owned())}
#[test] fn cli_hostile(){
 assert_eq!(run(&[]).0,2); assert_eq!(run(&["","--any"]).0,1); // absent vs empty
 assert_eq!(run(&[MAIN,"--net=mainnet"]).0,2); assert_eq!(run(&["--",MAIN]).0,2);
 assert_eq!(run(&["-"]).0,2); assert_eq!(run(&["--help"]).0,2);
 assert_eq!(run(&[MAIN,"--net","Mainnet"]).0,2); assert_eq!(run(&[MAIN,"--net",""]).0,2);
 assert_eq!(run(&["--net",MAIN]).0,2); assert_eq!(run(&[MAIN,"extra"]).0,2);
 let big="1".repeat(100_000); assert_eq!(run(&[&big,"--any"]).0,1);
 let padded=format!(" {MAIN} "); assert_eq!(run(&[&padded,"--any"]).0,1);
}
#[test] fn non_utf8_arg_refused_cleanly(){
 let a=std::ffi::OsString::from_vec(vec![0x34,0xff,0xfe]);
 let o=Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).arg(a).output().unwrap();
 assert_eq!(o.status.code(),Some(2),"stderr={}",String::from_utf8_lossy(&o.stderr));
}
