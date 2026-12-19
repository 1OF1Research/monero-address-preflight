use std::process::Command;
const MAIN:&str="42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
fn run(a:&[&str])->i32{Command::new(env!("CARGO_BIN_EXE_monero-address-preflight")).args(a).output().unwrap().status.code().unwrap()}
#[test] fn duplicate_choices_refused(){
 for a in [vec![MAIN,MAIN],vec![MAIN,"--net","mainnet","--any"],vec![MAIN,"--any","--net","mainnet"],vec![MAIN,"--net","mainnet","--net","testnet"],vec![MAIN,"--any","--any"]] {assert_eq!(run(&a),2,"{a:?}");}
}
#[test] fn single_choices_still_work(){
 assert_eq!(run(&[MAIN]),2); assert_eq!(run(&[MAIN,"--any"]),0);
 assert_eq!(run(&["--net","mainnet",MAIN]),0); assert_eq!(run(&[MAIN,"--net","testnet"]),1);
 assert_eq!(run(&[MAIN,"--net"]),2); assert_eq!(run(&[MAIN,"--bogus"]),2);
}
#[test] fn bare_invocation_refused_for_testnet_too(){
 // Choice A pin: the refusal is about the missing network choice,
 // not the address - a valid testnet address bare also exits 2,
 // and the same address with --any still validates.
 const TESTNET:&str="9sHLC9SCAwe9jiE5q6R6r8K97TmXRkh16UYWhTDm6HA4dwuw8v6RXkg4N46GHm5d3aDmTKwz6RDCYPArZdgRkoMWNKCLPcJ";
 assert_eq!(run(&[TESTNET]),2); assert_eq!(run(&[TESTNET,"--any"]),0);
 assert_eq!(run(&[TESTNET,"--net","testnet"]),0); assert_eq!(run(&[TESTNET,"--net","mainnet"]),1);
}
