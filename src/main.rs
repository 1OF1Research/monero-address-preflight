//! Offline Monero address preflight. Output shares four wallet-RPC
//! `validate_address` fields (valid, integrated, subaddress, nettype) but is
//! NOT its field shape: it adds payment_id and reason, has no
//! openalias_address. A network choice is required: --net <network> to
//! restrict, --any to accept any network; a bare invocation is a usage
//! refusal (exit 2), where the RPC defaults to the wallet's own network
//! and this tool has no wallet network to default to. No OpenAlias.
//! Checks Monero block Base58, the 4-byte Keccak-256 checksum, network/type
//! prefix, and exact payload length. It does NOT check Ed25519 point validity,
//! so a checksum-good address with bad points can still be refused by a wallet.
//! No keys, no network, no dependencies. Current-format only: Carrot as
//! first described kept current addresses, but Dec 2026 research reports
//! (383/384-bit and Jamtis directions) may require new addresses, so this
//! tool makes no migration promise; it proves a stored current address
//! book parses today, without a live wallet.
use std::io::Write;
use std::process::ExitCode;

// Diagnostics never panic on a closed/full stderr, and callers pass
// untrusted arguments through {:?} so controls cannot spoof lines.
fn err(m: String) { let _ = writeln!(std::io::stderr(), "{m}"); }

const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const CHARS_FOR_BYTES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn keccak_f(s: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
        0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
        0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
        0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
        0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
        0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008];
    // rho offsets derived, not table-copied
    let mut rho = [0u32; 25];
    let (mut x, mut y) = (1usize, 0usize);
    for t in 0..24u32 {
        rho[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
        let n = y; y = (2 * x + 3 * y) % 5; x = n;
    }
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 { c[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20]; }
        for x in 0..5 {
            let d = c[(x+4)%5] ^ c[(x+1)%5].rotate_left(1);
            for y in 0..5 { s[x+5*y] ^= d; }
        }
        let mut b = [0u64; 25];
        for x in 0..5 { for y in 0..5 {
            b[y + 5*((2*x+3*y)%5)] = s[x+5*y].rotate_left(rho[x+5*y]);
        }}
        for x in 0..5 { for y in 0..5 {
            s[x+5*y] = b[x+5*y] ^ ((!b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]);
        }}
        s[0] ^= rc;
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut s = [0u64; 25];
    let mut block = vec![0u8; RATE];
    let mut chunks = data.chunks_exact(RATE);
    for ch in &mut chunks {
        for (i, &byte) in ch.iter().enumerate() { s[i/8] ^= (byte as u64) << (8*(i%8)); }
        keccak_f(&mut s);
    }
    let rem = chunks.remainder();
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01; // original Keccak suffix, not SHA3 0x06
    block[RATE-1] ^= 0x80;
    for (i, &byte) in block.iter().enumerate() { s[i/8] ^= (byte as u64) << (8*(i%8)); }
    keccak_f(&mut s);
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = (s[i/8] >> (8*(i%8))) as u8; }
    out
}

fn decode_block(text: &[u8]) -> Result<Vec<u8>, String> {
    let nbytes = CHARS_FOR_BYTES.iter().position(|&c| c == text.len())
        .filter(|&n| n > 0).ok_or_else(|| format!("bad final block length {}", text.len()))?;
    let mut value: u128 = 0;
    for &ch in text {
        let digit = ALPHABET.iter().position(|&a| a == ch)
            .ok_or_else(|| format!("character {:?} is not in the Monero Base58 alphabet", ch as char))?;
        value = value * 58 + digit as u128;
    }
    if nbytes < 16 && value >= (1u128 << (8 * nbytes)) {
        return Err("Base58 block overflows its byte width".into());
    }
    Ok((0..nbytes).rev().map(|i| (value >> (8*i)) as u8).collect())
}

pub fn base58_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() || !text.is_ascii() { return Err("empty or non-ASCII input".into()); }
    let b = text.as_bytes(); let mut out = Vec::new(); let mut i = 0;
    while i < b.len() {
        let take = usize::min(11, b.len() - i);
        out.extend(decode_block(&b[i..i+take])?); i += take;
    }
    Ok(out)
}

pub fn base58_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for ch in data.chunks(8) {
        let mut v: u128 = 0;
        for &x in ch { v = (v << 8) | x as u128; }
        let n = CHARS_FOR_BYTES[ch.len()];
        let mut buf = vec![b'1'; n];
        for i in (0..n).rev() { buf[i] = ALPHABET[(v % 58) as usize]; v /= 58; }
        out.push_str(std::str::from_utf8(&buf).unwrap());
    }
    out
}

#[derive(Debug, PartialEq)]
pub struct Verdict { pub valid: bool, pub integrated: bool, pub subaddress: bool,
    pub nettype: &'static str, pub payment_id: Option<String>, pub reason: String }

fn classify(prefix: u8) -> Option<(&'static str, bool, bool)> {
    // (nettype, integrated, subaddress); cryptonote_config.h values
    Some(match prefix {
        18 => ("mainnet", false, false), 19 => ("mainnet", true, false), 42 => ("mainnet", false, true),
        53 => ("testnet", false, false), 54 => ("testnet", true, false), 63 => ("testnet", false, true),
        24 => ("stagenet", false, false), 25 => ("stagenet", true, false), 36 => ("stagenet", false, true),
        _ => return None,
    })
}

pub fn validate(address: &str, want_net: Option<&str>) -> Verdict {
    let bad = |r: String| Verdict { valid: false, integrated: false, subaddress: false,
        nettype: "", payment_id: None, reason: r };
    // No trimming: padded input is not the address named (ASCII and
    // Unicode whitespace both passed silently before, 2026-12-16).
    // Length first, so decode work is bounded before it starts.
    if address.len() != 95 && address.len() != 106 {
        return bad(format!("{} bytes; standard/subaddress is 95 characters, integrated is 106", address.len()));
    }
    let raw = match base58_decode(address) { Ok(v) => v, Err(e) => return bad(e) };
    if raw.len() != 69 && raw.len() != 77 {
        return bad(format!("decoded {} bytes; standard/subaddress is 69, integrated is 77", raw.len()));
    }
    let (body, sum) = raw.split_at(raw.len() - 4);
    if keccak256(body)[..4] != *sum { return bad("checksum mismatch".into()); }
    if body[0] & 0x80 != 0 { return bad("multi-byte prefix varint is not a known Monero address prefix".into()); }
    let Some((net, integrated, subaddress)) = classify(body[0]) else {
        return bad(format!("unknown network/type prefix {}", body[0]));
    };
    let want_len = if integrated { 77 } else { 69 };
    if raw.len() != want_len {
        return bad(format!("prefix {} needs {} decoded bytes, got {}", body[0], want_len, raw.len()));
    }
    if let Some(w) = want_net { if w != net {
        return Verdict { valid: false, integrated, subaddress, nettype: net,
            payment_id: None, reason: format!("address is {net}, caller asked for {w}") };
    }}
    Verdict { valid: true, integrated, subaddress, nettype: net,
        payment_id: integrated.then(|| body[65..73].iter().map(|b| format!("{b:02x}")).collect()),
        reason: "block Base58, checksum, prefix and length all hold; Ed25519 points not checked".into() }
}

fn main() -> ExitCode {
    // args() panics (exit 101) on a non-UTF-8 argument; refuse cleanly.
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() { Ok(s) => args.push(s),
            Err(_) => { err(format!("argument is not valid UTF-8")); return ExitCode::from(2); } }
    }
    let mut net: Option<&str> = None; let mut addr: Option<&str> = None; let mut i = 0;
    // One address, one network choice. Last-wins parsing silently
    // validated a different address than the first one named, and a
    // trailing --any quietly dropped a restrictive --net (proven
    // 2026-12-14, slice-b differential); both are refused now.
    let mut net_chosen = false;
    while i < args.len() {
        match args[i].as_str() {
            "--any" | "--net" if net_chosen => {
                err(format!("network chosen twice")); return ExitCode::from(2); }
            "--any" => { net = None; net_chosen = true; }
            "--net" => { i += 1; match args.get(i) { Some(s) => { net = Some(s.as_str()); net_chosen = true; }
                None => { err(format!("--net needs a network")); return ExitCode::from(2); } } }
            s if !s.starts_with('-') => {
                if addr.is_some() { err(format!("more than one address")); return ExitCode::from(2); }
                addr = Some(s);
            }
            s => { err(format!("unknown option {s:?}")); return ExitCode::from(2); }
        } i += 1;
    }
    let Some(addr) = addr else {
        err(format!("usage: monero-address-preflight <address> [--net mainnet|testnet|stagenet | --any]"));
        return ExitCode::from(2);
    };
    // Choice A (settled 2026-12-17): a network choice is required.
    // A bare invocation once accepted any network silently, the one
    // underspecified shape that produced a confident-looking verdict
    // instead of a refusal; --any keeps that capability explicit.
    if !net_chosen {
        err(format!("usage: monero-address-preflight <address> [--net mainnet|testnet|stagenet | --any]"));
        return ExitCode::from(2);
    }
    if let Some(n) = net { if !["mainnet","testnet","stagenet"].contains(&n) {
        err(format!("unknown network {n:?}")); return ExitCode::from(2); } }
    let v = validate(addr, net);
    // A verdict nobody received is not a success: output failure is 2,
    // never a println! panic (101, proven on /dev/full 2026-12-16).
    if writeln!(std::io::stdout(), "{{\"valid\":{},\"integrated\":{},\"subaddress\":{},\"nettype\":{:?},\"payment_id\":{},\"reason\":{:?}}}",
        v.valid, v.integrated, v.subaddress, v.nettype,
        v.payment_id.as_deref().map(|p| format!("{p:?}")).unwrap_or("null".into()), v.reason).is_err() {
        return ExitCode::from(2); }
    if v.valid { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAIN: &str = "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
    const SUB: &str = "84QRUYawRNrU3NN1VpFRndSukeyEb3Xpv8qZjjsoJZnTYpDYceuUTpog13D7qPxpviS7J29bSgSkR11hFFoXWk2yNdsR9WF";
    fn make(prefix: u8, extra: &[u8]) -> String {
        let mut body = vec![prefix]; body.extend((0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        body.extend(extra); let sum = keccak256(&body); body.extend(&sum[..4]); base58_encode(&body)
    }
    #[test] fn keccak_empty_vector() {
        assert_eq!(keccak256(b"").iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }
    #[test] fn published_mainnet_and_subaddress() {
        let v = validate(MAIN, Some("mainnet")); assert!(v.valid && !v.subaddress, "{v:?}");
        let v = validate(SUB, Some("mainnet")); assert!(v.valid && v.subaddress, "{v:?}");
        assert_eq!(MAIN.len(), 95);
    }
    #[test] fn all_nine_prefixes_and_integrated_id() {
        for (p, net, integ, sub) in [(18,"mainnet",false,false),(19,"mainnet",true,false),(42,"mainnet",false,true),
            (53,"testnet",false,false),(54,"testnet",true,false),(63,"testnet",false,true),
            (24,"stagenet",false,false),(25,"stagenet",true,false),(36,"stagenet",false,true)] {
            let a = make(p, if integ { &[1,2,3,4,5,6,7,8] } else { &[] });
            let v = validate(&a, None);
            assert!(v.valid && v.nettype == net && v.integrated == integ && v.subaddress == sub, "{p} {v:?}");
            if integ { assert_eq!(a.len(), 106); assert_eq!(v.payment_id.as_deref(), Some("0102030405060708")); }
        }
    }
    #[test] fn refusals() {
        let mut flipped = MAIN.to_string(); flipped.replace_range(94..95, "1");
        assert!(!validate(&flipped, None).valid);                       // checksum / block
        assert!(!validate(MAIN, Some("testnet")).valid);                 // wrong network
        assert!(!validate(&MAIN[..94], None).valid);                     // short
        assert!(!validate(&format!("0{}", &MAIN[1..]), None).valid);     // 0 not in alphabet
        assert!(!validate(&make(99, &[]), None).valid);                  // unknown prefix, good checksum
        assert!(!validate(&make(19, &[]), None).valid);                  // integrated prefix, standard length
        assert!(!validate("", None).valid);
        assert!(!validate(&"z".repeat(95), None).valid);                 // block overflow or checksum
    }
    #[test] fn public_client_vectors_2026_12_14() {
        // monero-oxide address vectors as published (deepwiki read 2026-12-14);
        // Monero base58.cpp 8-byte all-FF case reported jpXCZedGfVQ.
        assert_eq!(base58_encode(&[0xff; 8]), "jpXCZedGfVQ");
        let std_a = "4B33mFPMq6mKi7Eiyd5XuyKRVMGVZz1Rqb9ZTyGApXW5d1aT7UBDZ89ewmnWFkzJ5wPd2SFbn313vCT8a4E2Qf4KQH4pNey";
        let integ = "4Ljin4CrSNHKi7Eiyd5XuyKRVMGVZz1Rqb9ZTyGApXW5d1aT7UBDZ89ewmnWFkzJ5wPd2SFbn313vCT8a4E2Qf4KbaTH6MnpXSn88oBX35";
        let sub = "8C5zHM5ud8nGC4hC2ULiBLSWx9infi8JUUmWEat4fcTf8J4H38iWYVdFmPCA9UmfLTZxD43RsyKnGEdZkoGij6csDeUnbEB";
        assert!(validate(std_a, Some("mainnet")).valid);
        let v = validate(integ, Some("mainnet")); assert!(v.valid && v.integrated && v.payment_id.is_some(), "{v:?}");
        let v = validate(sub, Some("mainnet")); assert!(v.valid && v.subaddress, "{v:?}");
    }
    #[test] fn round_trip_every_block_width() {
        for n in 1..=80usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base58_decode(&base58_encode(&data)).unwrap(), data, "n={n}");
        }
    }
}

#[cfg(test)]
mod hostile {
    use super::*;
    const MAIN: &str = "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
    fn make(prefix: u8, extra: &[u8]) -> String {
        let mut body = vec![prefix]; body.extend((0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        body.extend(extra); let sum = keccak256(&body); body.extend(&sum[..4]); base58_encode(&body)
    }
    #[test] fn every_prefix_both_lengths() {
        for p in 0..=255u8 {
            assert_eq!(validate(&make(p, &[]), None).valid, [18,42,53,63,24,36].contains(&p), "std {p}");
            assert_eq!(validate(&make(p, &[0;8]), None).valid, [19,54,25].contains(&p), "int {p}");
        }
    }
    #[test] fn whitespace_and_unicode_refused() {
        for s in [format!(" {MAIN}"), format!("{MAIN}\n"), format!("\u{a0}{MAIN}\u{2003}"),
                  format!("{}\u{200b}{}", &MAIN[..40], &MAIN[40..]), format!("{} {}", &MAIN[..40], &MAIN[40..]),
                  format!("\u{444}{}", &MAIN[1..])] {
            assert!(!validate(&s, None).valid, "accepted {s:?}");
        }
    }
    #[test] fn lengths_checksums_and_zero() {
        for n in [0usize,1,4,8,94,96,105,107,1000] { assert!(!validate(&"1".repeat(n), None).valid, "{n}"); }
        assert!(!validate(&format!("{MAIN}1"), None).valid);
        // body mutated, checksum not recomputed
        let mut raw = base58_decode(MAIN).unwrap(); raw[10] ^= 1;
        assert!(!validate(&base58_encode(&raw), None).valid);
        let mut raw = base58_decode(MAIN).unwrap(); let l=raw.len(); raw[l-1] ^= 1;
        assert!(!validate(&base58_encode(&raw), None).valid);
        // zero payment id is present, not absent
        let v = validate(&make(19, &[0;8]), None);
        assert!(v.valid && v.payment_id.as_deref() == Some("0000000000000000"), "{v:?}");
        assert_eq!(validate(MAIN, None).payment_id, None);
        // documented bound: all-zero keys, good checksum, passes (points unchecked)
        let mut body = vec![18u8]; body.extend([0u8;64]); let s=keccak256(&body); body.extend(&s[..4]);
        assert!(validate(&base58_encode(&body), None).valid);
        assert!(!validate("donate.example.org", None).valid);
        assert!(!validate(MAIN, Some("Mainnet")).valid);
        assert!(!validate(MAIN, Some("")).valid);
        assert!(!validate(&"1".repeat(1_000_000), None).valid);
        // overflow in a full block and in the final block
        assert!(!validate(&format!("{}{}", "z".repeat(11), &MAIN[11..]), None).valid);
        assert!(!validate(&format!("{}{}", &MAIN[..88], "z".repeat(7)), None).valid);
    }
}
