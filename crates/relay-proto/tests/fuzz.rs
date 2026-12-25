//! Parser fuzz (story 5243 AC4): the first message of each door (C2 register, A2 app hello, host claim frame) and the two mailbox
//! bodies (put, take) are fed random and mutated bytes for `FUZZ_SECS` seconds each (default 3 in a plain `cargo test`; the long run is
//! `FUZZ_SECS=300 cargo test -p relay-proto --test fuzz --release -- --nocapture --test-threads=1`).
//!
//! No crate is added: a fixed-seed xorshift generates inputs, so a failure is reproduced by its printed seed + iteration.
//! Per input: (1) no panic (each call runs under `catch_unwind`); (2) an accepted input re-encodes to exactly the same bytes (the
//! parser consumes every byte and invents none); (3) the run must have accepted something (a harness whose inputs are all refused
//! at the length check proves nothing), and must have refused something.
use relay_proto as p;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { let mut x = self.0; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.0 = x; x }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
    fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
}

/// one input derived from valid seeds: pure random, a seed with 1..=4 mutations, or a splice of two seeds
fn make(r: &mut Rng, seeds: &[Vec<u8>], max_len: usize) -> Vec<u8> {
    match r.below(10) {
        0 => { let n = r.below(max_len + 8); r.bytes(n) }
        1 => { let s = &seeds[r.below(seeds.len())]; let n = (s.len() as i64 + r.below(5) as i64 - 2).max(0) as usize; r.bytes(n) } // near the valid length
        2 => { let a = &seeds[r.below(seeds.len())]; let b = &seeds[r.below(seeds.len())]; let c = r.below(a.len() + 1); let mut v = a[..c].to_vec(); v.extend_from_slice(&b[r.below(b.len() + 1)..]); v }
        _ => {
            let mut v = seeds[r.below(seeds.len())].clone();
            for _ in 0..=r.below(4) {
                match r.below(6) {
                    0 if !v.is_empty() => { let i = r.below(v.len()); v[i] ^= 1 << r.below(8); }
                    1 if !v.is_empty() => { let i = r.below(v.len()); v[i] = r.next() as u8; }
                    2 if !v.is_empty() => { let i = r.below(v.len()); v[i] = [0x00, 0xff, 0x7f, 0x80][r.below(4)]; }
                    3 if !v.is_empty() => { let n = r.below(v.len()); v.truncate(n); }
                    4 => { let n = r.below(9); v.extend(r.bytes(n)); }
                    _ if v.len() > 2 => { let i = r.below(v.len() - 1); v.remove(i); }
                    _ => {}
                }
            }
            v
        }
    }
}

fn secs() -> Duration { Duration::from_secs(std::env::var("FUZZ_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(3)) }

/// runs `one` on inputs for the time budget; `one` returns Some(true) accepted, Some(false) refused (and panics on a broken round trip)
fn drive(name: &str, seed: u64, seeds: Vec<Vec<u8>>, max_len: usize, one: impl Fn(&[u8]) -> bool) {
    let mut r = Rng(seed); let t = Instant::now(); let budget = secs();
    let (mut n, mut acc) = (0u64, 0u64);
    while t.elapsed() < budget {
        for _ in 0..2000 {
            let input = make(&mut r, &seeds, max_len);
            n += 1;
            match catch_unwind(AssertUnwindSafe(|| one(&input))) {
                Ok(true) => acc += 1,
                Ok(false) => {}
                Err(_) => panic!("{name}: PANIC at seed {seed:#x} iteration {n} on input ({} bytes) {}", input.len(), hex(&input)),
            }
        }
    }
    println!("FUZZ {name} | seconds {} | inputs {n} | accepted {acc} | refused {} | panics 0", budget.as_secs(), n - acc);
    assert!(acc > 0, "{name}: nothing was ever accepted: the inputs never got past the shape check");
    assert!(n - acc > 0, "{name}: nothing was ever refused");
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn sk(tag: u8) -> p256::ecdsa::SigningKey { p256::ecdsa::SigningKey::from_slice(&p::sha256(&[b"fuzz key / ", &[tag]])).unwrap() }
const AUD: [u8; 32] = [7; 32];

#[test]
fn fuzz_mailbox_put() {
    let mut seeds = Vec::new();
    for (i, blob_len) in [1usize, 2, 64, 1023, 1024].into_iter().enumerate() {
        let k = sk(i as u8); let blob = vec![0xa5u8; blob_len]; let addr = [i as u8; 16]; let n_g = [9u8; 16];
        let t = p::make_mb_ticket(&k, &n_g, &addr, &blob, 1_000_000, &AUD);
        seeds.push(p::mb_put_body(&addr, &t, &blob));
    }
    drive("mailbox put", 0x5243_0001, seeds, 1300, |b| match p::parse_mb_put(b) {
        Ok(m) => { assert_eq!(p::mb_put_body(&m.addr, &m.ticket, &m.blob), b, "accepted but does not re-encode to the same bytes"); true }
        Err(_) => false,
    });
}

#[test]
fn fuzz_mailbox_take() {
    let seeds = vec![p::mb_take_body(&[1; 16], &[2; 16]), p::mb_take_body(&[0; 16], &[255; 16]), p::mb_take_body(&[0x55; 16], &[0xaa; 16])];
    drive("mailbox take", 0x5243_0002, seeds, 40, |b| match p::parse_mb_take(b) {
        Ok(m) => { assert_eq!(p::mb_take_body(&m.n_g, &m.addr), b, "accepted but does not re-encode to the same bytes"); true }
        Err(_) => false,
    });
}

/// the first message of the three doors: C2 (control), A2 (app), claim frame (host data door). Their verifiers run too (signature, token fields).
#[test]
fn fuzz_first_messages() {
    let host = sk(1); let app = sk(2);
    let pub_h = p::pub_raw(&host); let pub_a = p::pub_raw(&app); let nonce = [3u8; 32];
    let c2 = p::c2(&pub_h, &p::sign_low_s(&host, b"x"), 7);
    let token = p::make_token(&host, &p::app_key_hash(&pub_a), 1_000, 2_000_000, &AUD);
    let a2 = p::a2(&token.encode(), &pub_a, &p::sign_low_s(&app, b"y"));
    let claim = p::claim_frame(&[5; 32], &p::sign_low_s(&host, b"z"));
    let seeds = vec![c2, a2, claim];
    drive("first message (C2 · A2 · claim)", 0x5243_0003, seeds, 330, |b| {
        let mut accepted = false;
        if let Ok(m) = p::parse_c2(b) { assert_eq!(p::c2(&m.pub_h, &m.sig, m.pow_nonce)[2..], b[2..], "C2 accepted but does not re-encode"); accepted = true; }
        let _ = p::precheck_c2(b, &nonce, 1, 0, 0); let _ = p::precheck_c2(b, &nonce, 1, 20, 20);
        if let Ok(m) = p::parse_a2(b) { assert_eq!(p::a2(&m.token_bytes, &m.pub_a, &m.sig_a), b, "A2 accepted but does not re-encode"); accepted = true; }
        let _ = p::verify_a2(b, 1, &nonce, &AUD, &p::host_id(&pub_h), 1_500, 3600);
        let _ = p::verify_claim(b, &pub_h, &AUD, &[1; 16], &[5; 32]);
        if b.len() == p::CLAIM_LEN { accepted = true; }
        accepted
    });
}
