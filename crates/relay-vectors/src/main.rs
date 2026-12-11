//! Generates `relay-v1.json`: fixed keys / nonces / times, layouts, positive and negative vectors.
//! Every vector is self-checked against `relay-proto` while it is generated (positives must verify,
//! negatives must fail with exactly the stated internal word), so a bad vector cannot be written.
//! Usage: relay-vectors > relay-v1.json

use p256::ecdsa::SigningKey;
use relay_proto::*;
use serde_json::{json, Value};

fn h(b: &[u8]) -> String { hex::encode(b) }
fn key(tag: &str) -> SigningKey {
    let mut n = 0u32;
    loop {
        let seed = sha256(&[b"relay-v1 test-vector key / ", tag.as_bytes(), &n.to_be_bytes()]);
        if let Ok(sk) = SigningKey::from_slice(&seed) { return sk; }
        n += 1;
    }
}
fn nonce(tag: &str) -> [u8; 32] { sha256(&[b"relay-v1 test-vector nonce / ", tag.as_bytes()]) }
fn id16(tag: &str) -> [u8; 16] { sha256(&[b"relay-v1 test-vector id16 / ", tag.as_bytes()])[..16].try_into().unwrap() }
fn key_json(sk: &SigningKey) -> Value {
    let p = pub_raw(sk);
    json!({ "private_hex": h(&sk.to_bytes()), "pub_raw": h(&p), "subject_digest": h(&sha256(&[&p])) })
}

const NOW: u64 = 1_800_000_000_000; // fixed "relay clock"
const MAX_TTL_S: u32 = 2_592_000;
const POW_BITS: u8 = 12;
const RPOW_BITS: u8 = 10;

fn main() {
    let host = key("host"); let app = key("app"); let app2 = key("app2"); let other_host = key("other-host");
    let (ph, pa, pa2, poh) = (pub_raw(&host), pub_raw(&app), pub_raw(&app2), pub_raw(&other_host));
    let hid = host_id(&ph); let akh = app_key_hash(&pa); let akh2 = app_key_hash(&pa2);
    let auth = normalize_authority("wss://relay.example").unwrap();
    let aud = aud_hash(&auth);
    let other_aud = aud_hash(&normalize_authority("wss://other-relay.example").unwrap());

    // ---------- control messages
    let n_c1 = nonce("c1"); let relay_ms = NOW;
    let m_c1 = c1(&n_c1, relay_ms, POW_BITS);
    let pow_nonce = solve_reg_pow(&n_c1, &ph, POW_BITS);
    let sig_reg = sign_low_s(&host, &reg_sign_input(&aud, &n_c1, &ph, relay_ms));
    let m_c2 = c2(&ph, &sig_reg, pow_nonce);
    assert_eq!(verify_c2(&m_c2, &aud, &n_c1, relay_ms, VER, POW_BITS, POW_BITS), Ok(ph));
    let conn_id = id16("conn"); let cap = nonce("cap");
    let m_c4 = c4(&conn_id, &cap, &akh);
    let until = NOW + 8 * 24 * 3600 * 1000;
    assert!(c6_until_ok(NOW, MAX_TTL_S, until));

    // ---------- tokens, A2
    let nbf = NOW - 1000; let exp_general = nbf + 30 * 24 * 3600 * 1000;
    let tok_general = make_token(&host, &akh, nbf, exp_general, &aud);
    let exp_pairing = nbf + 5 * 60 * 1000;
    let tok_pairing = make_token(&host, &[0u8; 32], nbf, exp_pairing, &aud);
    // v1.11 (㊸): on a pairing connection the C4 32-byte field is pairing_ref = SHA-256(normalised token body), never 0
    let pairing_ref = tok_pairing.body_hash();
    assert_ne!(pairing_ref, [0u8; 32]);
    let m_c4_pairing = c4(&id16("conn-pairing"), &nonce("cap-pairing"), &pairing_ref);
    let n_a1 = nonce("a1"); let m_a1 = a1(&n_a1, NOW);
    let mk_a2 = |tok: &Token, app_sk: &SigningKey, au: &[u8; 32], nn: &[u8; 32], hidv: &[u8; 32]| {
        let tb = tok.encode();
        let sig = sign_low_s(app_sk, &app_sign_input(au, nn, &tb, hidv));
        a2(&tb, &pub_raw(app_sk), &sig)
    };
    let a2_general = mk_a2(&tok_general, &app, &aud, &n_a1, &hid);
    let a2_pairing = mk_a2(&tok_pairing, &app, &aud, &n_a1, &hid); // fresh app key in real life; any key here
    assert_eq!(a2_general.len(), 308); assert_eq!(a2_pairing.len(), 308);
    assert_eq!(verify_a2(&a2_general, VER, &n_a1, &aud, &hid, NOW, MAX_TTL_S), Ok(akh));
    assert_eq!(verify_a2(&a2_pairing, VER, &n_a1, &aud, &hid, NOW, MAX_TTL_S), Ok(akh));

    // ---------- claim, grant, push, revoke
    let claim_sig = sign_low_s(&host, &claim_sign_input(&aud, &conn_id, &cap));
    let claim = claim_frame(&cap, &claim_sig);
    assert_eq!(verify_claim(&claim, &ph, &aud, &conn_id, &cap), Ok(()));
    let push_token = b"push-token-0123456789abcdef-fixed-test-value".to_vec();
    let gf = GrantFields { aud: &aud, pub_a: &pa, host_id: &hid, grant_id: *b"grant-01", platform: 1,
        push_token: &push_token, nbf_ms: NOW - 1000, exp_ms: NOW + 7 * 24 * 3600 * 1000 - 2000 };
    let grant = make_grant(&app, &gf);
    assert_eq!(grant.len(), GRANT_FIXED + push_token.len());
    assert!(verify_grant(&grant, &aud, NOW).is_ok());
    let push_req = make_push_request(&host, &PushFields { grant: &grant, kind: 1, name: "agent-1", req_nonce: *b"reqnonce", ts_ms: NOW, pub_h: &ph });
    let rp = solve_rpow(&aud, &pa, RPOW_BITS);
    let prevoke = make_prevoke(&app, &aud, rp);
    assert_eq!(prevoke.len(), 138);
    assert_eq!(verify_prevoke(&prevoke, &aud, RPOW_BITS).map(|k| h(&k)), Ok(h(&akh[..16])));

    // ---------- negatives (each self-checked)
    let mut neg: Vec<Value> = vec![];
    let mut add = |id: &str, kind: &str, bytes: &[u8], ctx: Value, expect: &str, got: Result<(), Reject>| {
        assert_eq!(got.map_err(|r| r.as_word()), Err(expect), "negative vector {id} did not fail as {expect}");
        neg.push(json!({ "id": id, "kind": kind, "hex": h(bytes), "context": ctx, "expect": expect }));
    };
    let ctx_a2 = |au: &[u8; 32], nn: &[u8; 32], hidv: &[u8; 32], now: u64, ttl: u32| json!({
        "a1_ver": 1, "aud_hash": h(au), "a1_nonce": h(nn), "address_host_id": h(hidv), "now_ms": now, "max_token_ttl_s": ttl });
    let v_a2 = |b: &[u8], au: &[u8; 32], nn: &[u8; 32], hidv: &[u8; 32], now: u64, ttl: u32| verify_a2(b, VER, nn, au, hidv, now, ttl).map(|_| ());
    // lengths
    let mut a2_long = a2_general.clone(); a2_long.push(0);
    add("a2-309-bytes-outer-ver-field-added", "a2", &a2_long, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "bad_message", v_a2(&a2_long, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let a2_short = a2_general[..307].to_vec();
    add("a2-307-bytes", "a2", &a2_short, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "bad_message", v_a2(&a2_short, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    // token version 2 (still correctly signed) must not match A1 version 1
    let mut t_v2 = tok_general.clone(); t_v2.ver = 2;
    t_v2.sig = sign_low_s(&host, &token_sign_input(2, &ph, &akh, nbf, exp_general, &aud));
    let b = mk_a2(&t_v2, &app, &aud, &n_a1, &hid);
    add("a2-token-ver-2-vs-a1-ver-1", "a2", &b, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    // off-curve host point
    let mut t_bad = tok_general.clone(); t_bad.pub_h[40] ^= 1;
    let b = mk_a2(&t_bad, &app, &aud, &n_a1, &host_id(&t_bad.pub_h));
    add("a2-token-host-point-off-curve", "a2", &b, ctx_a2(&aud, &n_a1, &host_id(&t_bad.pub_h), NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &host_id(&t_bad.pub_h), NOW, MAX_TTL_S));
    // DER-looking signature, r = 0, high-s on sigA and on sigT
    let mut b = a2_general.clone(); for (i, x) in [0x30u8, 0x44, 0x02, 0x20].iter().enumerate() { b[244 + i] = *x; }
    add("a2-sigA-der-shaped", "a2", &b, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let mut b = a2_general.clone(); for i in 0..32 { b[244 + i] = 0; }
    add("a2-sigA-r-zero", "a2", &b, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let sa: [u8; 64] = a2_general[244..308].try_into().unwrap();
    let mut b = a2_general.clone(); b[244..308].copy_from_slice(&high_s_twin(&sa));
    add("a2-sigA-high-s", "a2", &b, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let mut t_hs = tok_pairing.clone(); t_hs.sig = high_s_twin(&t_hs.sig);
    let b = mk_a2(&t_hs, &app, &aud, &n_a1, &hid);
    add("a2-pairing-token-sigT-high-s-variant", "a2", &b, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&b, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    // wrong aud / pairing token on another relay / wrong nonce / wrong host id
    add("a2-different-aud", "a2", &a2_general, ctx_a2(&other_aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&a2_general, &other_aud, &n_a1, &hid, NOW, MAX_TTL_S));
    add("a2-pairing-token-used-on-another-relay", "a2", &a2_pairing, ctx_a2(&other_aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&a2_pairing, &other_aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let n_other = nonce("a1-other");
    add("a2-different-nonce", "a2", &a2_general, ctx_a2(&aud, &n_other, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&a2_general, &aud, &n_other, &hid, NOW, MAX_TTL_S));
    let hid_other = host_id(&poh);
    add("a2-different-host-id", "a2", &a2_general, ctx_a2(&aud, &n_a1, &hid_other, NOW, MAX_TTL_S), "refused_auth", v_a2(&a2_general, &aud, &n_a1, &hid_other, NOW, MAX_TTL_S));
    // time rules
    add("a2-token-expired", "a2", &a2_general, ctx_a2(&aud, &n_a1, &hid, exp_general, MAX_TTL_S), "token_expired", v_a2(&a2_general, &aud, &n_a1, &hid, exp_general, MAX_TTL_S));
    add("a2-token-nbf-in-future", "a2", &a2_general, ctx_a2(&aud, &n_a1, &hid, nbf - 120_001, MAX_TTL_S), "refused_auth", v_a2(&a2_general, &aud, &n_a1, &hid, nbf - 120_001, MAX_TTL_S));
    let mk_tok = |akh_: &[u8; 32], nbf_: u64, exp_: u64| make_token(&host, akh_, nbf_, exp_, &aud);
    let bb = mk_a2(&mk_tok(&akh, nbf, nbf), &app, &aud, &n_a1, &hid);
    add("a2-token-exp-not-after-nbf", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let bb = mk_a2(&mk_tok(&akh, nbf, nbf + (MAX_TTL_S as u64) * 1000 + 1), &app, &aud, &n_a1, &hid);
    add("a2-token-ttl-over-cap", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let bb = mk_a2(&mk_tok(&akh, nbf, nbf + 3_599_999), &app, &aud, &n_a1, &hid);
    add("a2-token-ttl-under-one-hour", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let bb = mk_a2(&mk_tok(&akh, 5, u64::MAX), &app, &aud, &n_a1, &hid);
    add("a2-token-time-overflow", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let bb = mk_a2(&mk_tok(&akh, nbf, exp_general), &app2, &aud, &n_a1, &hid);
    add("a2-token-app-key-hash-mismatch", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    let bb = mk_a2(&mk_tok(&[0u8; 32], nbf, nbf + 5 * 60 * 1000 + 1), &app, &aud, &n_a1, &hid);
    add("a2-pairing-token-longer-than-offer-life", "a2", &bb, ctx_a2(&aud, &n_a1, &hid, NOW, MAX_TTL_S), "refused_auth", v_a2(&bb, &aud, &n_a1, &hid, NOW, MAX_TTL_S));
    // C2 negatives
    let ctx_c2 = |socket_bits: u8, required: u8| json!({ "aud_hash": h(&aud), "c1_nonce": h(&n_c1), "c1_relay_ms": relay_ms, "c1_ver": 1,
        "socket_pow_bits": socket_bits, "required_pow_bits": required });
    let v_c2 = |b: &[u8], sb: u8, rq: u8| verify_c2(b, &aud, &n_c1, relay_ms, VER, sb, rq).map(|_| ());
    add("c2-139-plus-1", "c2", &[m_c2.clone(), vec![0]].concat(), ctx_c2(POW_BITS, POW_BITS), "bad_message", v_c2(&[m_c2.clone(), vec![0]].concat(), POW_BITS, POW_BITS));
    add("c2-pow-below-socket-bits", "c2", &c2(&ph, &sig_reg, pow_nonce.wrapping_add(1)), ctx_c2(POW_BITS, POW_BITS), "pow_invalid",
        v_c2(&c2(&ph, &sig_reg, pow_nonce.wrapping_add(1)), POW_BITS, POW_BITS));
    add("c2-socket-bits-lower-than-now-required", "c2", &m_c2, ctx_c2(POW_BITS, POW_BITS + 1), "pow_invalid", v_c2(&m_c2, POW_BITS, POW_BITS + 1));
    let wrong_sig = sign_low_s(&other_host, &reg_sign_input(&aud, &n_c1, &ph, relay_ms));
    add("c2-signed-by-another-host-key", "c2", &c2(&ph, &wrong_sig, pow_nonce), ctx_c2(POW_BITS, POW_BITS), "refused_auth", v_c2(&c2(&ph, &wrong_sig, pow_nonce), POW_BITS, POW_BITS));
    add("c2-high-s", "c2", &c2(&ph, &high_s_twin(&sig_reg), pow_nonce), ctx_c2(POW_BITS, POW_BITS), "refused_auth", v_c2(&c2(&ph, &high_s_twin(&sig_reg), pow_nonce), POW_BITS, POW_BITS));
    // claim negatives
    let ctx_claim = json!({ "host_pub": h(&ph), "aud_hash": h(&aud), "conn_id": h(&conn_id), "expected_cap": h(&cap) });
    let mut f = claim.clone(); f[40] ^= 1;
    add("claim-cap-ok-sigC-wrong", "claim", &f, ctx_claim.clone(), "claim_invalid", verify_claim(&f, &ph, &aud, &conn_id, &cap));
    let mut f = claim.clone(); f[0] ^= 1;
    add("claim-cap-wrong", "claim", &f, ctx_claim.clone(), "cap_invalid", verify_claim(&f, &ph, &aud, &conn_id, &cap));
    add("claim-95-bytes", "claim", &claim[..95], ctx_claim.clone(), "claim_invalid", verify_claim(&claim[..95], &ph, &aud, &conn_id, &cap));
    let hs = claim_frame(&cap, &high_s_twin(&claim_sig));
    add("claim-high-s", "claim", &hs, ctx_claim.clone(), "claim_invalid", verify_claim(&hs, &ph, &aud, &conn_id, &cap));
    // grant negatives
    let ctx_g = json!({ "aud_hash": h(&aud), "now_ms": NOW });
    let mut g = grant.clone(); g[2] = g[2].wrapping_add(1);
    add("grant-len-field-wrong", "grant", &g, ctx_g.clone(), "bad_message", verify_grant(&g, &aud, NOW).map(|_| ()));
    let g_long = make_grant(&app, &GrantFields { exp_ms: NOW + 7 * 24 * 3600 * 1000 + 1, ..GrantFields { aud: &aud, pub_a: &pa, host_id: &hid, grant_id: *b"grant-02", platform: 1, push_token: &push_token, nbf_ms: NOW - 1000, exp_ms: 0 } });
    add("grant-exp-beyond-max-ttl", "grant", &g_long, ctx_g.clone(), "refused_auth", verify_grant(&g_long, &aud, NOW).map(|_| ()));
    let g_plat = make_grant(&app, &GrantFields { aud: &aud, pub_a: &pa, host_id: &hid, grant_id: *b"grant-03", platform: 3, push_token: &push_token, nbf_ms: NOW - 1000, exp_ms: NOW + 1000 });
    add("grant-platform-3", "grant", &g_plat, ctx_g.clone(), "bad_message", verify_grant(&g_plat, &aud, NOW).map(|_| ()));
    let g_nbf = make_grant(&app, &GrantFields { aud: &aud, pub_a: &pa, host_id: &hid, grant_id: *b"grant-04", platform: 1, push_token: &push_token, nbf_ms: NOW + 10, exp_ms: NOW + 5 });
    add("grant-nbf-after-exp", "grant", &g_nbf, ctx_g.clone(), "bad_message", verify_grant(&g_nbf, &aud, NOW).map(|_| ()));
    add("grant-other-aud", "grant", &grant, json!({ "aud_hash": h(&other_aud), "now_ms": NOW }), "refused_auth", verify_grant(&grant, &other_aud, NOW).map(|_| ()));
    let mut g_trail = grant.clone(); g_trail.push(0);
    add("grant-trailing-byte", "grant", &g_trail, ctx_g.clone(), "bad_message", verify_grant(&g_trail, &aud, NOW).map(|_| ()));
    // prevoke negatives
    let ctx_p = json!({ "aud_hash": h(&aud), "rpow_bits": RPOW_BITS });
    add("prevoke-137-bytes", "prevoke", &prevoke[..137], ctx_p.clone(), "bad_message", verify_prevoke(&prevoke[..137], &aud, RPOW_BITS).map(|_| ()));
    let mut pv = prevoke.clone(); pv.push(0);
    add("prevoke-139-bytes", "prevoke", &pv, ctx_p.clone(), "bad_message", verify_prevoke(&pv, &aud, RPOW_BITS).map(|_| ()));
    let pv_pow = make_prevoke(&app, &aud, rp.wrapping_add(1));
    let pv_pow = if leading_zero_bits(&rpow_hash(&aud, &pa, rp.wrapping_add(1))) >= RPOW_BITS as u32 { make_prevoke(&app, &aud, rp.wrapping_add(7919)) } else { pv_pow };
    add("prevoke-pow-too-low", "prevoke", &pv_pow, ctx_p.clone(), "pow_invalid", verify_prevoke(&pv_pow, &aud, RPOW_BITS).map(|_| ()));
    let mut pv_hs = prevoke.clone(); let s64: [u8; 64] = pv_hs[74..138].try_into().unwrap(); pv_hs[74..138].copy_from_slice(&high_s_twin(&s64));
    add("prevoke-high-s", "prevoke", &pv_hs, ctx_p.clone(), "refused_auth", verify_prevoke(&pv_hs, &aud, RPOW_BITS).map(|_| ()));
    let mut pv_v = prevoke.clone(); pv_v[0] = 2;
    add("prevoke-ver-2", "prevoke", &pv_v, ctx_p.clone(), "bad_message", verify_prevoke(&pv_v, &aud, RPOW_BITS).map(|_| ()));

    // ---------- authority
    let auth_pos = [("https://relay.example", "wss://relay.example"), ("wss://relay.example:443", "wss://relay.example"),
        ("wss://relay.example:8443", "wss://relay.example:8443"), ("wss://bücher.example", "wss://xn--bcher-kva.example"),
        ("wss://[2001:db8::1]", "wss://[2001:db8::1]"), ("wss://[2001:db8::1]:8443", "wss://[2001:db8::1]:8443"),
        ("https://relay.example:443", "wss://relay.example")];
    let auth_neg = ["wss://Relay.example", "wss://relay.example.", "wss://relay.example/", "wss://relay.example/path", "wss://relay.example?x=1",
        "wss://u@relay.example", "wss://relay.example%41", "wss://relay.example:0", "wss://relay.example:65536", "wss://relay.example:0443",
        "wss://[2001:0db8::1]", "wss://[2001:DB8::1]", "wss://2001:db8::1", "ws://relay.example", "wss://", "wss://relay.example:", "wss://rel ay.example"];
    let auth_json = json!({
        "positive": auth_pos.iter().map(|(i, o)| { assert_eq!(&normalize_authority(i).unwrap(), o); json!({ "input": i, "canonical": o, "aud_hash": h(&aud_hash(o)) }) }).collect::<Vec<_>>(),
        "negative": auth_neg.iter().map(|i| { assert!(normalize_authority(i).is_err(), "{i}"); json!({ "input": i, "expect": "reject" }) }).collect::<Vec<_>>(),
    });

    // ---------- first-message lengths, label bytes, C6 until, layouts
    let first_cases: Vec<Value> = [51usize, 141, 50, 52, 125, 140, 142, 1, 1024, 1025].iter().map(|n| json!({ "len": n, "ok": first_msg_len_ok(*n) })).collect();
    let first = json!({ "allowed": FIRST_MSG_LENS, "max": FIRST_MSG_MAX, "cases": first_cases });
    let c6_cases = json!({ "now_ms": NOW, "max_token_ttl_s": MAX_TTL_S, "bound_ms": NOW + 2_592_000_000u64 + 86_400_000,
        "ok": [NOW + 2_592_000_000u64 + 86_400_000], "reject": [NOW + 2_592_000_000u64 + 86_400_001, u64::MAX],
        "overflow": { "now_ms": u64::MAX - 10, "max_token_ttl_s": u32::MAX, "until_ms": u64::MAX, "ok": false } });
    let labels: serde_json::Map<String, Value> = label::ALL.iter().map(|(n, b)| (n.to_string(), json!({ "ascii": String::from_utf8_lossy(&b[..b.len()-1]), "bytes_hex": h(b) }))).collect();

    // ---------- scenarios (stateful: replay with the named positives)
    let scenarios = json!([
        { "id": "pairing-token-second-use-after-commit", "steps": ["A2 a2_pairing -> accept(reserve)", "host C10 -> committed", "A2 a2_pairing again -> refused_auth"] },
        { "id": "host-C4-stale-pairing-ref-after-rotation", "steps": ["host opens offer O1 (ptoken T1, pairing_ref R1), then rotates to offer O2 (ptoken T2, pairing_ref R2)", "relay delivers C4 whose 32-byte field = R1 (old QR photo, T1 still inside its 5 minutes)", "host answers C5 REJECT: attempts counted 0, notice 0, new QR 0, offer O2 stays"] },
        { "id": "host-C4-current-pairing-ref", "steps": ["relay delivers C4 whose 32-byte field = R2 (current offer)", "host enters pairing wait and opens the data socket for one P1"] },
        { "id": "pairing-token-two-concurrent-A2", "steps": ["A2 a2_pairing on socket 1 and socket 2 at the same time -> exactly one reserves, the other refused_auth"] },
        { "id": "revoked-app-key-A2", "steps": ["host C6(app_key_hash=akh, until=now+1d)", "A2 a2_general -> refused_auth"] },
        { "id": "cap-already-used", "steps": ["host door claim -> pipe set up", "second host door with same conn_id and cap -> cap_invalid / 404 before upgrade"] },
        { "id": "A2-before-sync-complete", "steps": ["host registered, C9 not yet sent", "A2 a2_general -> refused_host (looks identical to host offline)"] },
        { "id": "sync-count-over-1024", "steps": ["C8 count=1025 -> close before reading entries (bad_message)"] },
        { "id": "C10-late-or-duplicate-or-other-epoch", "steps": ["C10 for conn that is FREE -> ignored", "C10 duplicate after COMMITTED -> idempotent", "C10 from a control connection with older sync_epoch -> ignored"] },
        { "id": "grant-of-revoked-app-key-push", "steps": ["POST prevoke (valid)", "POST push with grant of that app key -> same 204, no provider call"] },
        { "id": "text-frame", "steps": ["any text frame on any door -> close (text_frame)"] },
        { "id": "message-65541-bytes", "steps": ["binary frame of 65541 bytes -> close (message_too_large)"] },
        { "id": "first-message-FIRST_MSG_MAX-plus-1", "steps": ["first binary message 1025 bytes while waiting -> close (message_too_large)"] },
        { "id": "restart-after-dup-push-within-120s", "steps": ["same (host_id, grant_id, req_nonce, kind) within 120 s -> delivered at most once more after a restart"] }
    ]);

    let out = json!({
        "vector_set": "relay-v1", "spec": "v1.11+ (wire format unchanged since v1.11)", "version": 1,
        "notes": "All signatures are ECDSA P-256 / SHA-256, raw r||s, low-s, RFC 6979 deterministic. Hex everywhere. Private keys are test-only.",
        "fixed": { "now_ms": NOW, "relay_ms": relay_ms, "authority": auth, "aud_hash": h(&aud), "other_aud_hash": h(&other_aud), "ver": VER,
            "max_token_ttl_s": MAX_TTL_S, "pow_bits": POW_BITS, "rpow_bits": RPOW_BITS,
            "keys": { "host": key_json(&host), "app": key_json(&app), "app2": key_json(&app2), "other_host": key_json(&other_host) },
            "nonces": { "c1": h(&n_c1), "a1": h(&n_a1) }, "conn_id": h(&conn_id), "cap": h(&cap) },
        "labels": labels,
        "layouts": { "C1": 43, "C2": 139, "C3": 16, "C4": 81, "C5": 17, "C6": 41, "C7": 4, "C8": 3, "C9": 1, "C10": 17, "A1": 42, "A2": 308,
            "token": 178, "claim": 96, "grant_fixed": GRANT_FIXED, "prevoke": 138 },
        "positive": {
            "c1": { "hex": h(&m_c1), "nonce": h(&n_c1), "relay_ms": relay_ms, "pow_bits": POW_BITS },
            "c2": { "hex": h(&m_c2), "sign_input_hex": h(&reg_sign_input(&aud, &n_c1, &ph, relay_ms)), "pow_nonce": pow_nonce,
                    "pow_hash_hex": h(&reg_pow_hash(&n_c1, &ph, pow_nonce)) },
            "c3": { "hex": h(&c3(NOW, MAX_TTL_S, 8)), "max_token_ttl_s": MAX_TTL_S, "max_pipes": 8 },
            "c4_general": { "hex": h(&m_c4) }, "c4_pairing": { "hex": h(&m_c4_pairing), "pairing_ref": h(&pairing_ref) },
            "c5": { "hex": h(&c5(&conn_id)) }, "c6": { "hex": h(&c6(&akh, until)), "until_ms": until },
            "c7": { "hex": h(&c7(2, 0)) }, "c8": { "hex": h(&c8(1)) }, "c9": { "hex": h(&c9()) }, "c10": { "hex": h(&c10(&conn_id)) },
            "a1": { "hex": h(&m_a1), "nonce": h(&n_a1) },
            "token_general": { "hex": h(&tok_general.encode()), "sign_input_hex": h(&token_sign_input(VER, &ph, &akh, nbf, exp_general, &aud)), "sha256": h(&sha256(&[&tok_general.encode()])), "body_hash": h(&tok_general.body_hash()) },
            "token_pairing": { "hex": h(&tok_pairing.encode()), "sign_input_hex": h(&token_sign_input(VER, &ph, &[0u8; 32], nbf, exp_pairing, &aud)), "sha256": h(&sha256(&[&tok_pairing.encode()])), "body_hash": h(&tok_pairing.body_hash()) },
            "a2_general": { "hex": h(&a2_general), "len": a2_general.len(), "sha256_of_ticket": h(&sha256(&[&tok_general.encode()])), "sign_input_hex": h(&app_sign_input(&aud, &n_a1, &tok_general.encode(), &hid)) },
            "a2_pairing": { "hex": h(&a2_pairing), "len": a2_pairing.len(), "sha256_of_ticket": h(&sha256(&[&tok_pairing.encode()])), "sign_input_hex": h(&app_sign_input(&aud, &n_a1, &tok_pairing.encode(), &hid)) },
            "claim_frame": { "hex": h(&claim), "sign_input_hex": h(&claim_sign_input(&aud, &conn_id, &cap)) },
            "grant": { "hex": h(&grant), "len": grant.len(), "push_token_len": push_token.len() },
            "push_request": { "hex": h(&push_req), "len": push_req.len() },
            "prevoke": { "hex": h(&prevoke), "len": prevoke.len(), "pow_nonce": rp, "rpow_hash_hex": h(&rpow_hash(&aud, &pa, rp)), "app_digest16": h(&akh[..16]) }
        },
        "negative": neg,
        "authority": auth_json,
        "first_message": first, "c6_until": c6_cases, "scenarios": scenarios,
        "app2_pub_digest": h(&akh2)
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
