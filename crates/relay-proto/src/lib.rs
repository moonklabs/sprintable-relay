//! Wire formats, signing rules, token / grant / push layouts and proof-of-work for the
//! independent relay (spec §0–§5). Pure functions only: no I/O, no clocks, no randomness.
//! Everything here is deterministic so the same code produces and checks the shared test vectors.

use p256::ecdsa::{signature::hazmat::PrehashVerifier, signature::Signer, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::net::Ipv6Addr;

pub const VER: u8 = 1;
pub const MAX_GRANT_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
/// The two exact lengths of a first message: M1 of a general connection (141 bytes: x_id is 32 bytes, per the handshake contract layout)
/// and P1 (51 bytes).
pub const FIRST_MSG_LENS: [usize; 2] = [141, 51];
pub const FIRST_MSG_MAX: usize = 1024;

// ---- labels (spec §0): label || 0x00, ten of them -------------------------------------------
pub mod label {
    pub const REG: &[u8] = b"sprintable/relay/v1/reg\0";
    pub const TOKEN: &[u8] = b"sprintable/relay/v1/token\0";
    pub const APP: &[u8] = b"sprintable/relay/v1/app\0";
    pub const PUSH: &[u8] = b"sprintable/relay/v1/push\0";
    pub const PGRANT: &[u8] = b"sprintable/relay/v1/pgrant\0";
    pub const POW: &[u8] = b"sprintable/relay/v1/pow\0";
    pub const CLAIM: &[u8] = b"sprintable/relay/v1/claim\0";
    pub const PREVOKE: &[u8] = b"sprintable/relay/v1/prevoke\0";
    pub const RPOW: &[u8] = b"sprintable/relay/v1/rpow\0";
    /// mailbox put ticket (spec §1.9): the app contract's `mailbox_put` kind is this label
    pub const MBPUT: &[u8] = b"sprintable/relay/v1/mbput\0";
    pub const ALL: [(&str, &[u8]); 10] = [
        ("reg", REG), ("token", TOKEN), ("app", APP), ("push", PUSH), ("pgrant", PGRANT),
        ("pow", POW), ("claim", CLAIM), ("prevoke", PREVOKE), ("rpow", RPOW), ("mbput", MBPUT),
    ];
}

/// Why something was refused. Words match spec §1.6 (`as_word`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    BadMessage, RefusedAuth, CapInvalid, ClaimInvalid, PowInvalid, TokenExpired,
}
impl Reject {
    pub fn as_word(self) -> &'static str {
        match self {
            Reject::BadMessage => "bad_message", Reject::RefusedAuth => "refused_auth",
            Reject::CapInvalid => "cap_invalid", Reject::ClaimInvalid => "claim_invalid",
            Reject::PowInvalid => "pow_invalid", Reject::TokenExpired => "token_expired",
        }
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts { h.update(p); }
    h.finalize().into()
}

/// `label || 0x00 || fields...` (labels already carry the NUL).
pub fn sign_input(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut v = label.to_vec();
    for p in parts { v.extend_from_slice(p); }
    v
}

// ---- keys and signatures (ECDSA P-256 / SHA-256, raw r||s, low-s only) -----------------------
pub fn pub_raw(sk: &SigningKey) -> [u8; 65] {
    let pt = sk.verifying_key().to_sec1_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(pt.as_bytes());
    out
}

/// Deterministic (RFC 6979) signature, normalised to low-s.
pub fn sign_low_s(sk: &SigningKey, msg: &[u8]) -> [u8; 64] {
    let sig: Signature = sk.sign(msg);
    let sig = sig.normalize_s();
    sig.to_bytes().into()
}

/// The high-s twin of a valid signature (s' = n - s): same message, different valid-looking bytes.
pub fn high_s_twin(sig: &[u8; 64]) -> [u8; 64] {
    let s = Signature::from_slice(sig).expect("valid signature");
    let (r, sv) = s.split_scalars();
    let neg = -*sv.as_ref();
    let twin = Signature::from_scalars(r.to_bytes(), neg.to_bytes()).expect("twin");
    twin.to_bytes().into()
}

pub fn is_low_s(sig: &[u8; 64]) -> bool {
    match Signature::from_slice(sig) { Ok(s) => s.normalize_s() == s, Err(_) => false }
}

/// Verify raw signature: rejects off-curve points, r/s out of range, and high-s.
pub fn verify_low_s(pub65: &[u8; 65], msg: &[u8], sig: &[u8; 64]) -> Result<(), Reject> {
    if pub65[0] != 0x04 { return Err(Reject::RefusedAuth); }
    let vk = VerifyingKey::from_sec1_bytes(pub65).map_err(|_| Reject::RefusedAuth)?;
    let s = Signature::from_slice(sig).map_err(|_| Reject::RefusedAuth)?;
    if s.normalize_s() != s { return Err(Reject::RefusedAuth); }
    let digest = sha256(&[msg]);
    vk.verify_prehash(&digest, &s).map_err(|_| Reject::RefusedAuth)
}

pub fn host_id(pub_h: &[u8; 65]) -> [u8; 32] { sha256(&[pub_h]) }
pub fn app_key_hash(pub_a: &[u8; 65]) -> [u8; 32] { sha256(&[pub_a]) }

// ---- authority (spec §1.1): one parser, canonical form `wss://host[:port]` ---------------------
#[derive(Debug, PartialEq, Eq)]
pub struct AuthorityError(pub &'static str);

pub fn normalize_authority(input: &str) -> Result<String, AuthorityError> {
    let err = |m| Err(AuthorityError(m));
    let rest = if let Some(r) = input.strip_prefix("wss://") { r }
        else if let Some(r) = input.strip_prefix("https://") { r }
        else { return err("scheme"); };
    if rest.is_empty() || rest.chars().any(|c| matches!(c, ' ' | '/' | '?' | '#' | '@' | '%' | '\\') || c.is_control()) {
        return err("forbidden character");
    }
    let (host_part, port_part): (&str, Option<&str>) = if let Some(after) = rest.strip_prefix('[') {
        let end = after.find(']').ok_or(AuthorityError("bracket"))?;
        let inner = &after[..end];
        let tail = &after[end + 1..];
        let addr: Ipv6Addr = inner.parse().map_err(|_| AuthorityError("ipv6"))?;
        if addr.to_string() != inner { return err("ipv6 not canonical"); }
        let port = if tail.is_empty() { None } else { Some(tail.strip_prefix(':').ok_or(AuthorityError("port"))?) };
        return finish(format!("[{inner}]"), port);
    } else {
        match rest.matches(':').count() {
            0 => (rest, None),
            1 => { let (h, p) = rest.split_once(':').unwrap(); (h, Some(p)) }
            _ => return err("unbracketed ipv6"),
        }
    };
    if host_part.is_empty() || host_part.ends_with('.') { return err("host"); }
    if host_part.chars().any(|c| c.is_ascii_uppercase()) { return err("uppercase"); }
    let host = if host_part.is_ascii() {
        host_part.to_string()
    } else {
        idna::domain_to_ascii_strict(host_part).map_err(|_| AuthorityError("idna"))?
    };
    if host.len() > 253 || host.split('.').any(|l| l.is_empty() || l.len() > 63
        || l.starts_with('-') || l.ends_with('-')
        || !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
        return err("label");
    }
    return finish(host, port_part);

    fn finish(host: String, port: Option<&str>) -> Result<String, AuthorityError> {
        let mut out = format!("wss://{host}");
        if let Some(p) = port {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) || p.len() > 5 {
                return Err(AuthorityError("port"));
            }
            let n: u32 = p.parse().map_err(|_| AuthorityError("port"))?;
            if !(1..=65535).contains(&n) { return Err(AuthorityError("port")); }
            if n != 443 { out.push_str(&format!(":{n}")); }
        }
        Ok(out)
    }
}
pub fn aud_hash(canonical: &str) -> [u8; 32] { sha256(&[canonical.as_bytes()]) }

// ---- fixed-length control messages (§1.2, §1.4) ----------------------------------------------
fn exact<const N: usize>(b: &[u8]) -> Result<&[u8; N], Reject> { b.try_into().map_err(|_| Reject::BadMessage) }

pub fn c1(nonce: &[u8; 32], relay_ms: u64, pow_bits: u8) -> Vec<u8> {
    let mut v = vec![0x01, VER]; v.extend_from_slice(nonce); v.extend_from_slice(&relay_ms.to_be_bytes()); v.push(pow_bits); v
}
pub fn c2(pub_h: &[u8; 65], sig: &[u8; 64], pow_nonce: u64) -> Vec<u8> {
    let mut v = vec![0x02, VER]; v.extend_from_slice(pub_h); v.extend_from_slice(sig); v.extend_from_slice(&pow_nonce.to_be_bytes()); v
}
pub struct C2 { pub ver: u8, pub pub_h: [u8; 65], pub sig: [u8; 64], pub pow_nonce: u64 }
pub fn parse_c2(b: &[u8]) -> Result<C2, Reject> {
    let a = exact::<139>(b)?;
    if a[0] != 0x02 { return Err(Reject::BadMessage); }
    Ok(C2 { ver: a[1], pub_h: a[2..67].try_into().unwrap(), sig: a[67..131].try_into().unwrap(),
            pow_nonce: u64::from_be_bytes(a[131..139].try_into().unwrap()) })
}
pub fn c3(relay_ms: u64, max_token_ttl_s: u32, max_pipes: u16) -> Vec<u8> {
    let mut v = vec![0x03, VER]; v.extend_from_slice(&relay_ms.to_be_bytes());
    v.extend_from_slice(&max_token_ttl_s.to_be_bytes()); v.extend_from_slice(&max_pipes.to_be_bytes()); v
}
pub fn c4(conn_id: &[u8; 16], cap: &[u8; 32], app_key_hash: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x04]; v.extend_from_slice(conn_id); v.extend_from_slice(cap); v.extend_from_slice(app_key_hash); v
}
pub fn c5(conn_id: &[u8; 16]) -> Vec<u8> { let mut v = vec![0x05]; v.extend_from_slice(conn_id); v }
pub fn c6(app_key_hash: &[u8; 32], until_ms: u64) -> Vec<u8> {
    let mut v = vec![0x06]; v.extend_from_slice(app_key_hash); v.extend_from_slice(&until_ms.to_be_bytes()); v
}
pub fn c7(reason: u8, retry_after_s: u16) -> Vec<u8> { let mut v = vec![0x07, reason]; v.extend_from_slice(&retry_after_s.to_be_bytes()); v }
pub fn c8(count: u16) -> Vec<u8> { let mut v = vec![0x08]; v.extend_from_slice(&count.to_be_bytes()); v }
pub fn c9() -> Vec<u8> { vec![0x09] }
pub fn c10(conn_id: &[u8; 16]) -> Vec<u8> { let mut v = vec![0x0A]; v.extend_from_slice(conn_id); v }
pub fn a1(nonce: &[u8; 32], relay_ms: u64) -> Vec<u8> {
    let mut v = vec![0x01, VER]; v.extend_from_slice(nonce); v.extend_from_slice(&relay_ms.to_be_bytes()); v
}

/// C6 (§1.2): `until_ms <= now_ms + max_token_ttl_s*1000 + 86_400_000`, checked arithmetic, ms vs s.
pub fn c6_until_ok(now_ms: u64, max_token_ttl_s: u32, until_ms: u64) -> bool {
    let Some(span) = (max_token_ttl_s as u64).checked_mul(1000) else { return false };
    let Some(span) = span.checked_add(86_400_000) else { return false };
    let Some(bound) = now_ms.checked_add(span) else { return false };
    until_ms <= bound
}

// ---- C2 signature input and registration PoW (§1.2) -------------------------------------------
pub fn reg_sign_input(aud: &[u8; 32], nonce: &[u8; 32], pub_h: &[u8; 65], relay_ms: u64) -> Vec<u8> {
    sign_input(label::REG, &[aud, nonce, pub_h, &relay_ms.to_be_bytes()])
}
pub fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0; for b in h { if *b == 0 { n += 8; } else { n += b.leading_zeros(); break; } } n
}
pub fn reg_pow_hash(nonce: &[u8; 32], pub_h: &[u8; 65], pow_nonce: u64) -> [u8; 32] {
    sha256(&[label::POW, nonce, pub_h, &pow_nonce.to_be_bytes()])
}
pub fn solve_reg_pow(nonce: &[u8; 32], pub_h: &[u8; 65], bits: u8) -> u64 {
    (0u64..).find(|n| leading_zero_bits(&reg_pow_hash(nonce, pub_h, *n)) >= bits as u32).unwrap()
}


/// C2 verification in the spec order: length -> ver -> point -> socket pow_bits >= required ->
/// pow hash -> signature (low-s). `socket_pow_bits` is what C1 told this socket; `required_bits` is "now".
pub fn verify_c2(b: &[u8], aud: &[u8; 32], nonce: &[u8; 32], relay_ms: u64, c1_ver: u8,
                 socket_pow_bits: u8, required_bits: u8) -> Result<[u8; 65], Reject> {
    precheck_c2(b, nonce, c1_ver, socket_pow_bits, required_bits)?.verify_signature(aud, nonce, relay_ms)
}

/// A C2 that passed every check except the signature (length, version, point, pow bits, pow hash). The signature check
/// is the expensive step; a server runs it on a bounded pool and only for a C2 that got this far.
#[derive(Clone, Debug)]
pub struct C2Checked { pub_h: [u8; 65], sig: [u8; 64] }
impl C2Checked {
    pub fn verify_signature(&self, aud: &[u8; 32], nonce: &[u8; 32], relay_ms: u64) -> Result<[u8; 65], Reject> {
        verify_low_s(&self.pub_h, &reg_sign_input(aud, nonce, &self.pub_h, relay_ms), &self.sig)?;
        Ok(self.pub_h)
    }
}
/// Spec order up to (not including) the signature: length -> ver -> point -> socket pow_bits >= required -> pow hash.
pub fn precheck_c2(b: &[u8], nonce: &[u8; 32], c1_ver: u8, socket_pow_bits: u8, required_bits: u8) -> Result<C2Checked, Reject> {
    let m = parse_c2(b)?;
    if m.ver != c1_ver { return Err(Reject::BadMessage); }
    VerifyingKey::from_sec1_bytes(&m.pub_h).map_err(|_| Reject::RefusedAuth)?;
    if socket_pow_bits < required_bits { return Err(Reject::PowInvalid); }
    if leading_zero_bits(&reg_pow_hash(nonce, &m.pub_h, m.pow_nonce)) < socket_pow_bits as u32 { return Err(Reject::PowInvalid); }
    Ok(C2Checked { pub_h: m.pub_h, sig: m.sig })
}
pub fn first_msg_len_ok(n: usize) -> bool { FIRST_MSG_LENS.contains(&n) }

// ---- token (§1.3), 178 bytes ------------------------------------------------------------------
pub const TOKEN_LEN: usize = 178;
#[derive(Clone, Debug)]
pub struct Token { pub ver: u8, pub pub_h: [u8; 65], pub app_key_hash: [u8; 32], pub nbf_ms: u64, pub exp_ms: u64, pub sig: [u8; 64] }
impl Token {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![self.ver]; v.extend_from_slice(&self.pub_h); v.extend_from_slice(&self.app_key_hash);
        v.extend_from_slice(&self.nbf_ms.to_be_bytes()); v.extend_from_slice(&self.exp_ms.to_be_bytes()); v.extend_from_slice(&self.sig); v
    }
    pub fn parse(b: &[u8]) -> Result<Token, Reject> {
        let a = exact::<TOKEN_LEN>(b)?;
        Ok(Token { ver: a[0], pub_h: a[1..66].try_into().unwrap(), app_key_hash: a[66..98].try_into().unwrap(),
            nbf_ms: u64::from_be_bytes(a[98..106].try_into().unwrap()), exp_ms: u64::from_be_bytes(a[106..114].try_into().unwrap()),
            sig: a[114..178].try_into().unwrap() })
    }
    /// Normalised body used as the pairing-token reservation key (signature bytes excluded).
    pub fn body_hash(&self) -> [u8; 32] {
        sha256(&[&[self.ver], &self.pub_h, &self.app_key_hash, &self.nbf_ms.to_be_bytes(), &self.exp_ms.to_be_bytes()])
    }
}
pub fn token_sign_input(ver: u8, pub_h: &[u8; 65], akh: &[u8; 32], nbf: u64, exp: u64, aud: &[u8; 32]) -> Vec<u8> {
    let aud_or_zero: [u8; 32] = if *akh == [0u8; 32] { *aud } else { [0u8; 32] };
    sign_input(label::TOKEN, &[&[ver], pub_h, akh, &nbf.to_be_bytes(), &exp.to_be_bytes(), &aud_or_zero])
}
pub fn make_token(sk: &SigningKey, akh: &[u8; 32], nbf: u64, exp: u64, aud: &[u8; 32]) -> Token {
    let pub_h = pub_raw(sk);
    let sig = sign_low_s(sk, &token_sign_input(VER, &pub_h, akh, nbf, exp, aud));
    Token { ver: VER, pub_h, app_key_hash: *akh, nbf_ms: nbf, exp_ms: exp, sig }
}
/// Stateless token checks the relay does on A2 (spec §1.3 / §1.4). `a1_ver` is the version it offered.
pub fn verify_token(t: &Token, a1_ver: u8, aud: &[u8; 32], now_ms: u64, max_ttl_s: u32) -> Result<(), Reject> {
    if t.ver != a1_ver { return Err(Reject::RefusedAuth); }
    verify_low_s(&t.pub_h, &token_sign_input(t.ver, &t.pub_h, &t.app_key_hash, t.nbf_ms, t.exp_ms, aud), &t.sig)?;
    if t.exp_ms <= t.nbf_ms { return Err(Reject::RefusedAuth); }
    let span = t.exp_ms - t.nbf_ms;
    let pairing = t.app_key_hash == [0u8; 32];
    if !pairing {
        let Some(max) = (max_ttl_s as u64).checked_mul(1000) else { return Err(Reject::RefusedAuth) };
        if span > max || span < 3_600_000 { return Err(Reject::RefusedAuth); }
    } else if span > 5 * 60 * 1000 { return Err(Reject::RefusedAuth); }
    let Some(lo) = t.nbf_ms.checked_sub(120_000) else { return Err(Reject::RefusedAuth) };
    if now_ms < lo { return Err(Reject::RefusedAuth); }
    if now_ms >= t.exp_ms { return Err(Reject::TokenExpired); }
    Ok(())
}

// ---- A2 (§1.4), 308 bytes ----------------------------------------------------------------------
pub const A2_LEN: usize = 308;
pub fn app_sign_input(aud: &[u8; 32], nonce: &[u8; 32], token: &[u8], host_id: &[u8; 32]) -> Vec<u8> {
    sign_input(label::APP, &[aud, nonce, &sha256(&[token]), host_id])
}
pub fn a2(token: &[u8], pub_a: &[u8; 65], sig_a: &[u8; 64]) -> Vec<u8> {
    let mut v = vec![0x02]; v.extend_from_slice(token); v.extend_from_slice(pub_a); v.extend_from_slice(sig_a); v
}
pub struct A2 { pub token: Token, pub token_bytes: Vec<u8>, pub pub_a: [u8; 65], pub sig_a: [u8; 64] }
pub fn parse_a2(b: &[u8]) -> Result<A2, Reject> {
    let a = exact::<A2_LEN>(b)?;
    if a[0] != 0x02 { return Err(Reject::BadMessage); }
    Ok(A2 { token: Token::parse(&a[1..179])?, token_bytes: a[1..179].to_vec(),
            pub_a: a[179..244].try_into().unwrap(), sig_a: a[244..308].try_into().unwrap() })
}
/// Full stateless A2 verification. Returns the app-key hash on success.
pub fn verify_a2(a2b: &[u8], a1_ver: u8, nonce: &[u8; 32], aud: &[u8; 32], addr_host_id: &[u8; 32],
                 now_ms: u64, max_ttl_s: u32) -> Result<[u8; 32], Reject> {
    let m = parse_a2(a2b)?;
    if host_id(&m.token.pub_h) != *addr_host_id { return Err(Reject::RefusedAuth); }
    verify_token(&m.token, a1_ver, aud, now_ms, max_ttl_s)?;
    let akh = app_key_hash(&m.pub_a);
    if m.token.app_key_hash != [0u8; 32] && m.token.app_key_hash != akh { return Err(Reject::RefusedAuth); }
    verify_low_s(&m.pub_a, &app_sign_input(aud, nonce, &m.token_bytes, addr_host_id), &m.sig_a)?;
    Ok(akh)
}

// ---- host data door (§1.4): cap || sigC, 96 bytes ---------------------------------------------
pub const CLAIM_LEN: usize = 96;
pub fn claim_sign_input(aud: &[u8; 32], conn_id: &[u8; 16], cap: &[u8; 32]) -> Vec<u8> { sign_input(label::CLAIM, &[aud, conn_id, cap]) }
pub fn claim_frame(cap: &[u8; 32], sig_c: &[u8; 64]) -> Vec<u8> { let mut v = cap.to_vec(); v.extend_from_slice(sig_c); v }
pub fn verify_claim(frame: &[u8], pub_h: &[u8; 65], aud: &[u8; 32], conn_id: &[u8; 16], expected_cap: &[u8; 32]) -> Result<(), Reject> {
    let f = exact::<CLAIM_LEN>(frame).map_err(|_| Reject::ClaimInvalid)?;
    let cap: [u8; 32] = f[..32].try_into().unwrap();
    let sig: [u8; 64] = f[32..].try_into().unwrap();
    let mut diff = 0u8; for i in 0..32 { diff |= cap[i] ^ expected_cap[i]; }
    if diff != 0 { return Err(Reject::CapInvalid); }
    verify_low_s(pub_h, &claim_sign_input(aud, conn_id, &cap), &sig).map_err(|_| Reject::ClaimInvalid)
}

// ---- push grant / request / revoke (§5) --------------------------------------------------------
pub const GRANT_FIXED: usize = 223;
pub struct GrantFields<'a> { pub aud: &'a [u8; 32], pub pub_a: &'a [u8; 65], pub host_id: &'a [u8; 32], pub grant_id: [u8; 8],
    pub platform: u8, pub push_token: &'a [u8], pub nbf_ms: u64, pub exp_ms: u64 }
pub fn grant_body(g: &GrantFields) -> Vec<u8> {
    let total = (GRANT_FIXED + g.push_token.len()) as u16;
    let mut v = vec![VER]; v.extend_from_slice(&total.to_be_bytes()); v.extend_from_slice(g.aud); v.extend_from_slice(g.pub_a);
    v.extend_from_slice(g.host_id); v.extend_from_slice(&g.grant_id); v.push(g.platform);
    v.extend_from_slice(&(g.push_token.len() as u16).to_be_bytes()); v.extend_from_slice(g.push_token);
    v.extend_from_slice(&g.nbf_ms.to_be_bytes()); v.extend_from_slice(&g.exp_ms.to_be_bytes()); v
}
pub fn make_grant(sk_app: &SigningKey, g: &GrantFields) -> Vec<u8> {
    let body = grant_body(g);
    let sig = sign_low_s(sk_app, &sign_input(label::PGRANT, &[&body]));
    let mut v = body; v.extend_from_slice(&sig); v
}
#[derive(Debug)]
pub struct Grant { pub aud: [u8; 32], pub pub_a: [u8; 65], pub host_id: [u8; 32], pub grant_id: [u8; 8], pub platform: u8,
    pub push_token: Vec<u8>, pub nbf_ms: u64, pub exp_ms: u64 }
/// Exact-consumption parse + all shape checks (N-M5) and sigG. Time window uses `now_ms`.
pub fn verify_grant(b: &[u8], aud: &[u8; 32], now_ms: u64) -> Result<Grant, Reject> {
    if b.len() < GRANT_FIXED + 1 || b[0] != VER { return Err(Reject::BadMessage); }
    let total = u16::from_be_bytes([b[1], b[2]]) as usize;
    let ptl = u16::from_be_bytes(b[1 + 2 + 32 + 65 + 32 + 8 + 1..1 + 2 + 32 + 65 + 32 + 8 + 1 + 2].try_into().unwrap()) as usize;
    if total != b.len() || total != GRANT_FIXED + ptl || !(1..=1024).contains(&ptl) { return Err(Reject::BadMessage); }
    let mut o = 3;
    let g_aud: [u8; 32] = b[o..o + 32].try_into().unwrap(); o += 32;
    let pub_a: [u8; 65] = b[o..o + 65].try_into().unwrap(); o += 65;
    let hid: [u8; 32] = b[o..o + 32].try_into().unwrap(); o += 32;
    let grant_id: [u8; 8] = b[o..o + 8].try_into().unwrap(); o += 8;
    let platform = b[o]; o += 1; o += 2;
    let push_token = b[o..o + ptl].to_vec(); o += ptl;
    let nbf = u64::from_be_bytes(b[o..o + 8].try_into().unwrap()); o += 8;
    let exp = u64::from_be_bytes(b[o..o + 8].try_into().unwrap()); o += 8;
    let sig: [u8; 64] = b[o..o + 64].try_into().unwrap();
    if !(platform == 1 || platform == 2) || nbf > exp { return Err(Reject::BadMessage); }
    if exp - nbf > MAX_GRANT_TTL_MS || g_aud != *aud { return Err(Reject::RefusedAuth); }
    let Some(lo) = nbf.checked_sub(120_000) else { return Err(Reject::RefusedAuth) };
    if now_ms < lo || now_ms >= exp || exp > now_ms.saturating_add(MAX_GRANT_TTL_MS) { return Err(Reject::RefusedAuth); }
    verify_low_s(&pub_a, &sign_input(label::PGRANT, &[&b[..o]]), &sig)?;
    Ok(Grant { aud: g_aud, pub_a, host_id: hid, grant_id, platform, push_token, nbf_ms: nbf, exp_ms: exp })
}
pub struct PushFields<'a> { pub grant: &'a [u8], pub kind: u8, pub name: &'a str, pub req_nonce: [u8; 8], pub ts_ms: u64, pub pub_h: &'a [u8; 65] }
pub fn push_sign_input(p: &PushFields) -> Vec<u8> {
    sign_input(label::PUSH, &[&[VER], &sha256(&[p.grant]), &[p.kind], &[p.name.len() as u8], p.name.as_bytes(), &p.req_nonce, &p.ts_ms.to_be_bytes(), p.pub_h])
}
pub fn make_push_request(sk_host: &SigningKey, p: &PushFields) -> Vec<u8> {
    let sig = sign_low_s(sk_host, &push_sign_input(p));
    let mut v = vec![VER]; v.extend_from_slice(p.grant); v.push(p.kind); v.push(p.name.len() as u8);
    v.extend_from_slice(p.name.as_bytes()); v.extend_from_slice(&p.req_nonce); v.extend_from_slice(&p.ts_ms.to_be_bytes());
    v.extend_from_slice(p.pub_h); v.extend_from_slice(&sig); v
}
pub const PREVOKE_LEN: usize = 138;
pub fn prevoke_sign_input(aud: &[u8; 32], pub_a: &[u8; 65], pow_nonce: u64) -> Vec<u8> {
    sign_input(label::PREVOKE, &[&[VER], aud, pub_a, &pow_nonce.to_be_bytes()])
}
pub fn rpow_hash(aud: &[u8; 32], pub_a: &[u8; 65], pow_nonce: u64) -> [u8; 32] { sha256(&[label::RPOW, aud, pub_a, &pow_nonce.to_be_bytes()]) }
pub fn solve_rpow(aud: &[u8; 32], pub_a: &[u8; 65], bits: u8) -> u64 {
    (0u64..).find(|n| leading_zero_bits(&rpow_hash(aud, pub_a, *n)) >= bits as u32).unwrap()
}
pub fn make_prevoke(sk_app: &SigningKey, aud: &[u8; 32], pow_nonce: u64) -> Vec<u8> {
    let pub_a = pub_raw(sk_app);
    let sig = sign_low_s(sk_app, &prevoke_sign_input(aud, &pub_a, pow_nonce));
    let mut v = vec![VER]; v.extend_from_slice(&pub_a); v.extend_from_slice(&pow_nonce.to_be_bytes()); v.extend_from_slice(&sig); v
}
/// Order: length -> ver -> point -> PoW -> signature(low-s). Returns the 16-byte table key on success.
pub fn verify_prevoke(b: &[u8], aud: &[u8; 32], rpow_bits: u8) -> Result<[u8; 16], Reject> {
    let a = exact::<PREVOKE_LEN>(b)?;
    if a[0] != VER { return Err(Reject::BadMessage); }
    let pub_a: [u8; 65] = a[1..66].try_into().unwrap();
    VerifyingKey::from_sec1_bytes(&pub_a).map_err(|_| Reject::RefusedAuth)?;
    let pow_nonce = u64::from_be_bytes(a[66..74].try_into().unwrap());
    if leading_zero_bits(&rpow_hash(aud, &pub_a, pow_nonce)) < rpow_bits as u32 { return Err(Reject::PowInvalid); }
    let sig: [u8; 64] = a[74..138].try_into().unwrap();
    verify_low_s(&pub_a, &prevoke_sign_input(aud, &pub_a, pow_nonce), &sig)?;
    Ok(app_key_hash(&pub_a)[..16].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_first_message_is_exactly_141_bytes_or_exactly_51() {
        assert_eq!(super::FIRST_MSG_LENS, [141, 51]);
        for n in [141usize, 51] { assert!(super::first_msg_len_ok(n), "{n}"); }
        // 125 was M1 when x_id was 16 bytes; every neighbour of both lengths and the old value are refused
        for n in [0usize, 1, 50, 52, 124, 125, 126, 140, 142, 192, 1024, 1025] { assert!(!super::first_msg_len_ok(n), "{n}"); }
    }

    use super::*;
    #[test]
    fn labels_are_prefix_free() {
        for (i, (_, a)) in label::ALL.iter().enumerate() { for (j, (_, b)) in label::ALL.iter().enumerate() {
            if i != j { assert!(!b.starts_with(a), "label prefix collision"); } } }
    }
    #[test]
    fn c6_bound_units() {
        let now = 1_800_000_000_000u64;
        assert!(c6_until_ok(now, 2_592_000, now + 2_592_000_000 + 86_400_000));
        assert!(!c6_until_ok(now, 2_592_000, now + 2_592_000_000 + 86_400_001));
        assert!(!c6_until_ok(u64::MAX - 10, u32::MAX, u64::MAX)); // overflow rejected
    }
    #[test]
    fn authority_cases() {
        assert_eq!(normalize_authority("https://relay.example").unwrap(), "wss://relay.example");
        assert_eq!(normalize_authority("wss://relay.example:443").unwrap(), "wss://relay.example");
        assert_eq!(normalize_authority("wss://relay.example:8443").unwrap(), "wss://relay.example:8443");
        assert_eq!(normalize_authority("wss://bücher.example").unwrap(), "wss://xn--bcher-kva.example");
        assert_eq!(normalize_authority("wss://[2001:db8::1]:8443").unwrap(), "wss://[2001:db8::1]:8443");
        for bad in ["wss://Relay.example", "wss://relay.example.", "wss://relay.example/", "wss://u@relay.example",
                    "wss://relay.example:0", "wss://relay.example:65536", "wss://relay.example:0443",
                    "wss://[2001:0db8::1]", "wss://2001:db8::1", "ws://relay.example", "wss://relay.example%41"] {
            assert!(normalize_authority(bad).is_err(), "{bad}");
        }
    }
}


// ---- mailbox (spec §1.9): put_ticket, put body, take body --------------------------------------------------
/// `ver ‖ pubH_raw ‖ n_g ‖ exp_ms ‖ sigM`
pub const MB_TICKET_LEN: usize = 154;
/// `ver ‖ addr ‖ ticket ‖ blob_len(u16)`: the fixed part of a put body; the blob follows
pub const MB_PUT_FIXED: usize = 1 + 16 + MB_TICKET_LEN + 2;
pub const MB_BLOB_MAX: usize = 1024;
pub const MB_PUT_MAX: usize = MB_PUT_FIXED + MB_BLOB_MAX;
/// `ver ‖ n_g ‖ addr`
pub const MB_TAKE_LEN: usize = 1 + 16 + 16;
/// a ticket ends at most this long after the relay time it is checked at; an entry lives this long from the put
pub const MB_TTL_MS: u64 = 120_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbTicket { pub ver: u8, pub pub_h: [u8; 65], pub n_g: [u8; 16], pub exp_ms: u64, pub sig: [u8; 64] }
impl MbTicket {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(MB_TICKET_LEN);
        v.push(self.ver); v.extend_from_slice(&self.pub_h); v.extend_from_slice(&self.n_g);
        v.extend_from_slice(&self.exp_ms.to_be_bytes()); v.extend_from_slice(&self.sig);
        v
    }
    pub fn parse(b: &[u8]) -> Result<MbTicket, Reject> {
        if b.len() != MB_TICKET_LEN || b[0] != VER { return Err(Reject::BadMessage); }
        Ok(MbTicket { ver: b[0], pub_h: b[1..66].try_into().unwrap(), n_g: b[66..82].try_into().unwrap(),
            exp_ms: u64::from_be_bytes(b[82..90].try_into().unwrap()), sig: b[90..154].try_into().unwrap() })
    }
    pub fn host_id(&self) -> [u8; 32] { host_id(&self.pub_h) }
}
/// `label.mbput ‖ ver ‖ pubH_raw ‖ n_g ‖ addr ‖ sha256(blob) ‖ u64(exp_ms) ‖ aud_hash`. The ticket stays 154 bytes: `addr` and the blob
/// hash are NOT carried in it, the relay recomputes them from the put body, so a ticket works for that address and that blob only
/// (app contract 15.3-f: the ticket is signed over `{n_g, addr, blob_sha256, exp}`).
pub fn mb_ticket_sign_input(ver: u8, pub_h: &[u8; 65], n_g: &[u8; 16], addr: &[u8; 16], blob_sha: &[u8; 32], exp_ms: u64, aud: &[u8; 32]) -> Vec<u8> {
    sign_input(label::MBPUT, &[&[ver], pub_h, n_g, addr, blob_sha, &exp_ms.to_be_bytes(), aud])
}
pub fn mb_blob_hash(blob: &[u8]) -> [u8; 32] { sha256(&[blob]) }
pub fn make_mb_ticket(sk: &SigningKey, n_g: &[u8; 16], addr: &[u8; 16], blob: &[u8], exp_ms: u64, aud: &[u8; 32]) -> MbTicket {
    let pub_h = pub_raw(sk);
    let sig = sign_low_s(sk, &mb_ticket_sign_input(VER, &pub_h, n_g, addr, &mb_blob_hash(blob), exp_ms, aud));
    MbTicket { ver: VER, pub_h, n_g: *n_g, exp_ms, sig }
}
/// The signature check alone (curve point, low s, signature over this relay's `aud_hash`, the address and the blob hash).
pub fn verify_mb_ticket(t: &MbTicket, addr: &[u8; 16], blob_sha: &[u8; 32], aud: &[u8; 32]) -> Result<(), Reject> {
    verify_low_s(&t.pub_h, &mb_ticket_sign_input(t.ver, &t.pub_h, &t.n_g, addr, blob_sha, t.exp_ms, aud), &t.sig)
}
/// A ticket is usable now when `now < exp_ms <= now + 120 s`, written as a subtraction so no u64 can overflow.
pub fn mb_ticket_time_ok(now_ms: u64, exp_ms: u64) -> bool {
    exp_ms > now_ms && exp_ms - now_ms <= MB_TTL_MS
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbPut { pub addr: [u8; 16], pub ticket: MbTicket, pub blob: Vec<u8> }
/// Exact consumption: `len == 173 + blob_len`, `blob_len` in 1..=1024, `ver == 1`, no byte left over.
pub fn parse_mb_put(b: &[u8]) -> Result<MbPut, Reject> {
    if b.len() < MB_PUT_FIXED + 1 || b.len() > MB_PUT_MAX || b[0] != VER { return Err(Reject::BadMessage); }
    let blob_len = u16::from_be_bytes([b[MB_PUT_FIXED - 2], b[MB_PUT_FIXED - 1]]) as usize;
    if blob_len == 0 || blob_len > MB_BLOB_MAX || b.len() != MB_PUT_FIXED + blob_len { return Err(Reject::BadMessage); }
    Ok(MbPut { addr: b[1..17].try_into().unwrap(), ticket: MbTicket::parse(&b[17..17 + MB_TICKET_LEN])?, blob: b[MB_PUT_FIXED..].to_vec() })
}
pub fn mb_put_body(addr: &[u8; 16], ticket: &MbTicket, blob: &[u8]) -> Vec<u8> {
    let mut v = vec![VER]; v.extend_from_slice(addr); v.extend_from_slice(&ticket.encode());
    v.extend_from_slice(&(blob.len() as u16).to_be_bytes()); v.extend_from_slice(blob);
    v
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbTake { pub n_g: [u8; 16], pub addr: [u8; 16] }
pub fn parse_mb_take(b: &[u8]) -> Result<MbTake, Reject> {
    if b.len() != MB_TAKE_LEN || b[0] != VER { return Err(Reject::BadMessage); }
    Ok(MbTake { n_g: b[1..17].try_into().unwrap(), addr: b[17..33].try_into().unwrap() })
}
pub fn mb_take_body(n_g: &[u8; 16], addr: &[u8; 16]) -> Vec<u8> { let mut v = vec![VER]; v.extend_from_slice(n_g); v.extend_from_slice(addr); v }
/// Shape, then time, then signature: the full ticket check as one function (the vectors use it; the server runs the same steps
/// in the same order but looks the host up between time and signature).
pub fn check_mb_ticket(b: &[u8], addr: &[u8; 16], blob: &[u8], aud: &[u8; 32], now_ms: u64) -> Result<MbTicket, Reject> {
    let t = MbTicket::parse(b)?;
    if !mb_ticket_time_ok(now_ms, t.exp_ms) { return Err(Reject::TokenExpired); }
    verify_mb_ticket(&t, addr, &mb_blob_hash(blob), aud)?;
    Ok(t)
}
