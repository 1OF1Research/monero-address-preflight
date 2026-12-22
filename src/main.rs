//! Offline Monero address preflight. Output shares four wallet-RPC
//! `validate_address` fields (valid, integrated, subaddress, nettype) but is
//! NOT its field shape: it adds payment_id and reason, has no
//! openalias_address. A network choice is required: --net <network> to
//! restrict, --any to accept any network; a bare invocation is a usage
//! refusal (exit 2), where the RPC defaults to the wallet's own network
//! and this tool has no wallet network to default to. No OpenAlias.
//! Checks Monero block Base58, the 4-byte Keccak-256 checksum, network/type
//! prefix, exact payload length, and Ed25519 point validity of both keys:
//! the wallet's check_address (each key decompresses to a curve point, is
//! not the identity, and lies in the main subgroup). Point checking was
//! added 2026-12-21 under the owner's ruling; before that it was the
//! tool's one disclosed bound.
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

// ---- Ed25519 point validity: the wallet's check_address, rebuilt ----
// Monero's get_account_address_from_str requires check_address on both
// keys: each 32-byte key must decompress to an Ed25519 point, must not
// be the identity, and must lie in the main subgroup (point * l is the
// identity), with l = 2^252 + 27742317777372353535851937790883648493
// the group order. Field arithmetic mod p = 2^255 - 19, radix 2^51
// limbs (i64 limbs, i128 products), written from the curve equations;
// no dependencies, like the rest of the tool. Semantics follow the
// independent oracle (p530-compare/rpc_oracle.py) exactly: y is read
// modulo p, the sign of x is the top bit of the last byte, and the
// x = 0 / sign = 1 encoding names no point. Limb invariant: every Fe
// produced here has limbs in [0, 2^55); fe_mul's i128 accumulators
// are sized for that with wide margin, and fe_tobytes fully reduces.

type Fe = [i64; 5];
const FE_MASK51: u64 = (1 << 51) - 1;
// p in radix 2^51 limbs: [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1]
const FE_P_LIMBS: Fe = [(1 << 51) - 19, (1 << 51) - 1, (1 << 51) - 1, (1 << 51) - 1, (1 << 51) - 1];
// Exponents as little-endian u64 limbs, derived from p in the record.
const EXP_P_MINUS_2: [u64; 4] = [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff];
const EXP_P_PLUS_3_OVER_8: [u64; 4] = [0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0x0fffffffffffffff];
const EXP_P_MINUS_1_OVER_4: [u64; 4] = [0xfffffffffffffffb, 0xffffffffffffffff, 0xffffffffffffffff, 0x1fffffffffffffff];
// Group order l, little-endian u64 limbs.
const GROUP_ORDER: [u64; 4] = [0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000];

fn fe_zero() -> Fe { [0; 5] }
fn fe_one() -> Fe { [1, 0, 0, 0, 0] }
fn fe_small(n: i64) -> Fe { [n, 0, 0, 0, 0] }

fn fe_reduce(s: [i128; 5]) -> Fe {
    let mut t = s;
    for i in 0..4 {
        let c = t[i] >> 51;
        t[i] -= c << 51;
        t[i + 1] += c;
    }
    let c = t[4] >> 51;
    t[4] -= c << 51;
    t[0] += 19 * c;
    let c = t[0] >> 51;
    t[0] -= c << 51;
    t[1] += c;
    [t[0] as i64, t[1] as i64, t[2] as i64, t[3] as i64, t[4] as i64]
}

fn fe_carry(h: &Fe) -> Fe {
    fe_reduce([h[0] as i128, h[1] as i128, h[2] as i128, h[3] as i128, h[4] as i128])
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]]
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // + 8p keeps every limb positive for inputs under the invariant.
    [a[0] + 8 * FE_P_LIMBS[0] - b[0], a[1] + 8 * FE_P_LIMBS[1] - b[1],
     a[2] + 8 * FE_P_LIMBS[2] - b[2], a[3] + 8 * FE_P_LIMBS[3] - b[3],
     a[4] + 8 * FE_P_LIMBS[4] - b[4]]
}

fn fe_neg(a: &Fe) -> Fe { fe_sub(&fe_zero(), a) }

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut s = [0i128; 5];
    for i in 0..5 { for j in 0..5 {
        let (x, y) = (a[i] as i128, b[j] as i128);
        if i + j < 5 { s[i + j] += x * y; } else { s[i + j - 5] += 19 * x * y; }
    }}
    fe_reduce(s)
}

fn fe_pow(x: &Fe, e: &[u64; 4]) -> Fe {
    let mut r = fe_one();
    for i in (0..256).rev() {
        r = fe_mul(&r, &r);
        if (e[i >> 6] >> (i & 63)) & 1 == 1 { r = fe_mul(&r, x); }
    }
    r
}

fn fe_inv(x: &Fe) -> Fe { fe_pow(x, &EXP_P_MINUS_2) }

fn fe_tobytes(h: &Fe) -> [u8; 32] {
    let h = fe_carry(&fe_carry(h));
    let mut w = [0u64; 4];
    w[0] = (h[0] as u64) | ((h[1] as u64) << 51);
    w[1] = ((h[1] as u64) >> 13) | ((h[2] as u64) << 38);
    w[2] = ((h[2] as u64) >> 26) | ((h[3] as u64) << 25);
    w[3] = ((h[3] as u64) >> 39) | ((h[4] as u64) << 12);
    const P: [u64; 4] = [0xffffffffffffffed, 0xffffffffffffffff,
                         0xffffffffffffffff, 0x7fffffffffffffff];
    // w holds the value in [0, 2^255 + eps); subtract p until canonical.
    for _ in 0..4 {
        let mut diff = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = w[i].overflowing_sub(P[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[i] = d2;
            borrow = (b1 || b2) as u64;
        }
        if borrow == 1 { break; }
        w = diff;
    }
    let mut out = [0u8; 32];
    for i in 0..4 { out[8 * i..8 * i + 8].copy_from_slice(&w[i].to_le_bytes()); }
    out
}

fn fe_iszero(h: &Fe) -> bool { fe_tobytes(h) == [0u8; 32] }
fn fe_eq(a: &Fe, b: &Fe) -> bool { fe_tobytes(a) == fe_tobytes(b) }

fn fe_frombytes(b: &[u8; 32]) -> Fe {
    // Caller has masked the sign bit (bit 255) out of b[31].
    let mut w = [0u64; 4];
    for i in 0..4 {
        w[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    [((w[0]) & FE_MASK51) as i64,
     (((w[0] >> 51) | (w[1] << 13)) & FE_MASK51) as i64,
     (((w[1] >> 38) | (w[2] << 26)) & FE_MASK51) as i64,
     (((w[2] >> 25) | (w[3] << 39)) & FE_MASK51) as i64,
     (((w[3] >> 12)) & FE_MASK51) as i64]
}

// d = -121665/121666 mod p and I = 2^((p-1)/4) = sqrt(-1), each
// derived once from the field operations above, never table-copied.
fn fe_d() -> Fe {
    static D: std::sync::OnceLock<Fe> = std::sync::OnceLock::new();
    *D.get_or_init(|| fe_neg(&fe_mul(&fe_small(121665), &fe_inv(&fe_small(121666)))))
}
fn fe_d2() -> Fe {
    static D2: std::sync::OnceLock<Fe> = std::sync::OnceLock::new();
    *D2.get_or_init(|| fe_add(&fe_d(), &fe_d()))
}
fn fe_sqrt_m1() -> Fe {
    static I: std::sync::OnceLock<Fe> = std::sync::OnceLock::new();
    *I.get_or_init(|| fe_pow(&fe_small(2), &EXP_P_MINUS_1_OVER_4))
}

/// Decompress a 32-byte encoding to (x, y), or None when the bytes
/// name no curve point. Mirrors the oracle's decompress step for step.
fn point_from_bytes(enc: &[u8]) -> Option<(Fe, Fe)> {
    if enc.len() != 32 { return None; }
    let mut b = [0u8; 32];
    b.copy_from_slice(enc);
    let sign = b[31] >> 7;
    b[31] &= 0x7f;
    let y = fe_frombytes(&b);
    let yy = fe_mul(&y, &y);
    let u = fe_sub(&yy, &fe_one());
    let v = fe_add(&fe_mul(&fe_d(), &yy), &fe_one());
    let xx = fe_mul(&u, &fe_inv(&v));
    let mut x = fe_pow(&xx, &EXP_P_PLUS_3_OVER_8);
    if !fe_eq(&fe_mul(&x, &x), &xx) { x = fe_mul(&x, &fe_sqrt_m1()); }
    if !fe_eq(&fe_mul(&x, &x), &xx) { return None; }
    if fe_iszero(&x) && sign == 1 { return None; }
    if (fe_tobytes(&x)[0] & 1) != sign { x = fe_neg(&x); }
    Some((x, y))
}

/// A point in extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z,
/// T = XY/Z. Formulas for the a = -1 twisted Edwards curve.
struct Ge { x: Fe, y: Fe, z: Fe, t: Fe }

fn ge_add(p: &Ge, q: &Ge) -> Ge {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &fe_d2());
    let z1z2 = fe_mul(&p.z, &q.z);
    let d = fe_add(&z1z2, &z1z2);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    Ge { x: fe_mul(&e, &f), y: fe_mul(&g, &h), t: fe_mul(&e, &h), z: fe_mul(&f, &g) }
}

fn ge_double(p: &Ge) -> Ge {
    let a = fe_mul(&p.x, &p.x);
    let b = fe_mul(&p.y, &p.y);
    let zz = fe_mul(&p.z, &p.z);
    let c = fe_add(&zz, &zz);
    let d = fe_neg(&a);
    let xy = fe_add(&p.x, &p.y);
    let e = fe_sub(&fe_sub(&fe_mul(&xy, &xy), &a), &b);
    let g = fe_add(&d, &b);
    let f = fe_sub(&g, &c);
    let h = fe_sub(&d, &b);
    Ge { x: fe_mul(&e, &f), y: fe_mul(&g, &h), t: fe_mul(&e, &h), z: fe_mul(&f, &g) }
}

fn ge_is_identity(p: &Ge) -> bool {
    fe_iszero(&p.x) && fe_iszero(&fe_sub(&p.y, &p.z))
}

/// The wallet's per-key check: the encoding decompresses to a curve
/// point, the point is not the identity, and point * l is the
/// identity (the point lies in the main subgroup).
pub fn check_key(enc: &[u8]) -> bool {
    let Some((x, y)) = point_from_bytes(enc) else { return false };
    if fe_iszero(&x) && fe_iszero(&fe_sub(&y, &fe_one())) { return false; }
    let base = Ge { t: fe_mul(&x, &y), x, y, z: fe_one() };
    let mut r = Ge { x: fe_zero(), y: fe_one(), z: fe_one(), t: fe_zero() };
    for i in (0..253).rev() {
        r = ge_double(&r);
        if (GROUP_ORDER[i >> 6] >> (i & 63)) & 1 == 1 { r = ge_add(&r, &base); }
    }
    ge_is_identity(&r)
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
    // check_address, as the wallet runs it: both keys must be valid
    // main-subgroup Ed25519 points. body is prefix || spend || view
    // (|| payment id when integrated).
    if !check_key(&body[1..33]) {
        return bad("spend key is not an Ed25519 point in the main subgroup".into());
    }
    if !check_key(&body[33..65]) {
        return bad("view key is not an Ed25519 point in the main subgroup".into());
    }
    Verdict { valid: true, integrated, subaddress, nettype: net,
        payment_id: integrated.then(|| body[65..73].iter().map(|b| format!("{b:02x}")).collect()),
        reason: "block Base58, checksum, prefix, length and Ed25519 point validity all hold".into() }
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
    // Real main-subgroup point encodings: the base point and its
    // double, as produced by the independent oracle. The pre-2026-12-21
    // suite built its synthetic addresses from a byte pattern whose
    // keys are not valid points at all; since the ruling build those
    // addresses are refused, and the pattern keys live in
    // point_validity_refusals below as a refusal case.
    const ENC_G: &str = "5866666666666666666666666666666666666666666666666666666666666666";
    const ENC_G2: &str = "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022";
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn make(prefix: u8, extra: &[u8]) -> String {
        let mut body = vec![prefix]; body.extend(unhex(ENC_G)); body.extend(unhex(ENC_G2));
        body.extend(extra); let sum = keccak256(&body); body.extend(&sum[..4]); base58_encode(&body)
    }
    fn addr_with(prefix: u8, spend: &[u8], view: &[u8]) -> String {
        let mut body = vec![prefix]; body.extend(spend); body.extend(view);
        let sum = keccak256(&body); body.extend(&sum[..4]); base58_encode(&body)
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
    #[test] fn point_validity_refusals() {
        // The classes the 2026-12-18 wallet-RPC comparison measured as
        // the preflight's one divergence; since the 2026-12-21 ruling
        // build every one is refused, matching the wallet.
        let g = unhex(ENC_G); let g2 = unhex(ENC_G2);
        assert!(validate(&addr_with(18, &g, &g2), None).valid);
        assert!(check_key(&g) && check_key(&g2));
        let mut identity = vec![0u8; 32]; identity[0] = 1;
        assert!(!validate(&addr_with(18, &identity, &g), None).valid);   // identity spend
        assert!(!validate(&addr_with(18, &g, &identity), None).valid);   // identity view
        assert!(!validate(&addr_with(18, &[0u8; 32], &g), None).valid);  // order-4 point (all-zero)
        let mut negy = vec![0xffu8; 32]; negy[0] = 0xec; negy[31] = 0x7f;
        assert!(!validate(&addr_with(18, &negy, &g), None).valid);       // order-2 point (y = -1)
        let mut nonpoint = vec![0u8; 32]; nonpoint[0] = 2;
        assert!(!validate(&addr_with(18, &nonpoint, &g), None).valid);   // not a curve point
        // the retired suite pattern: spend bytes do not decompress,
        // view bytes decompress outside the main subgroup
        let pat: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
        assert!(!validate(&addr_with(18, &pat[..32], &pat[32..]), None).valid);
        assert!(!check_key(&pat[..32]) && !check_key(&pat[32..]));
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
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn make(prefix: u8, extra: &[u8]) -> String {
        // valid main-subgroup keys (base point, its double), as in mod tests
        let mut body = vec![prefix];
        body.extend(unhex("5866666666666666666666666666666666666666666666666666666666666666"));
        body.extend(unhex("c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"));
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
        // all-zero keys, good checksum: refused since the 2026-12-21
        // ruling build (the all-zero encoding is an order-4 point,
        // outside the main subgroup); before that build this was the
        // documented bound and the address passed
        let mut body = vec![18u8]; body.extend([0u8;64]); let s=keccak256(&body); body.extend(&s[..4]);
        assert!(!validate(&base58_encode(&body), None).valid);
        assert!(!validate("donate.example.org", None).valid);
        assert!(!validate(MAIN, Some("Mainnet")).valid);
        assert!(!validate(MAIN, Some("")).valid);
        assert!(!validate(&"1".repeat(1_000_000), None).valid);
        // overflow in a full block and in the final block
        assert!(!validate(&format!("{}{}", "z".repeat(11), &MAIN[11..]), None).valid);
        assert!(!validate(&format!("{}{}", &MAIN[..88], "z".repeat(7)), None).valid);
    }
}
