use p256::ecdsa::SigningKey;
use relay_core::control::*;
use relay_proto as p;

const NOW: u64 = 1_800_000_000_000;
const TTL: u32 = 2_592_000;

fn key(tag: &str) -> SigningKey {
    let seed = p::sha256(&[b"core-test key / ", tag.as_bytes()]);
    SigningKey::from_slice(&seed).unwrap()
}
fn aud() -> [u8; 32] { p::aud_hash("wss://relay.example") }
fn session(bits: u8) -> (ControlSession, [u8; 32]) {
    let nonce = p::sha256(&[b"nonce"]);
    let (s, c1) = ControlSession::new(aud(), nonce, NOW, bits, Policy { max_token_ttl_s: TTL, max_pipes: 8 });
    assert_eq!(c1.len(), 43);
    (s, nonce)
}
fn c2_for(sk: &SigningKey, nonce: &[u8; 32], bits: u8) -> Vec<u8> {
    let pub_h = p::pub_raw(sk);
    let sig = p::sign_low_s(sk, &p::reg_sign_input(&aud(), nonce, &pub_h, NOW));
    p::c2(&pub_h, &sig, p::solve_reg_pow(nonce, &pub_h, bits))
}
fn ctx<'a>(req: u8, admit: &'a mut dyn FnMut(&[u8; 32]) -> Admit) -> Ctx<'a> { Ctx { now_ms: NOW, required_pow_bits: req, admit } }

#[test]
fn full_registration_then_empty_sync_opens() {
    let (mut s, nonce) = session(8);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    let st = s.on_binary(&c2_for(&key("h"), &nonce, 8), &mut ctx(8, &mut ok));
    assert_eq!(st.send.len(), 1); assert_eq!(st.send[0].len(), 16); assert_eq!(st.send[0][0], 3);
    assert!(matches!(st.events[0], Event::Registered { .. }));
    assert_eq!(s.phase(), Phase::AwaitC8);
    let st = s.on_binary(&p::c8(0), &mut ctx(8, &mut ok));
    assert_eq!(st.send, vec![p::c9()]); assert_eq!(s.phase(), Phase::Open);
}

#[test]
fn pow_below_required_is_told_before_any_signature_work() {
    // socket was given 8 bits but the occupancy step table now asks for 12: C7 reason 2, no signature check
    let (mut s, nonce) = session(8);
    let mut ok = |_: &[u8; 32]| panic!("capacity must not be consulted");
    let mut c = c2_for(&key("h"), &nonce, 8);
    let n = c.len(); c[n - 1] ^= 1; c[n - 70] ^= 0; // pow_nonce tail wrong too, irrelevant: the bits check comes first
    let st = s.on_binary(&c, &mut ctx(12, &mut ok));
    assert_eq!(st.send, vec![p::c7(2, 0)]); assert_eq!(st.close, Some(CloseKind::AfterFloor));
}

#[test]
fn wrong_pow_is_c7_but_bad_signature_is_silent() {
    let (mut s, nonce) = session(10);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    let sk = key("h"); let pub_h = p::pub_raw(&sk);
    // correct signature, pow_nonce that does not reach 10 bits
    let bad_pow = (0u64..).find(|n| p::leading_zero_bits(&p::reg_pow_hash(&nonce, &pub_h, *n)) < 10).unwrap();
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud(), &nonce, &pub_h, NOW));
    let st = s.on_binary(&p::c2(&pub_h, &sig, bad_pow), &mut ctx(10, &mut ok));
    assert_eq!(st.send, vec![p::c7(2, 0)]);
    // good pow, signature by another key
    let (mut s2, nonce2) = session(10);
    let other = p::sign_low_s(&key("x"), &p::reg_sign_input(&aud(), &nonce2, &pub_h, NOW));
    let st = s2.on_binary(&p::c2(&pub_h, &other, p::solve_reg_pow(&nonce2, &pub_h, 10)), &mut ctx(10, &mut ok));
    assert!(st.send.is_empty()); assert_eq!(st.close, Some(CloseKind::Silent));
}

#[test]
fn high_s_and_wrong_length_are_silent() {
    let (mut s, nonce) = session(4);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    let sk = key("h"); let pub_h = p::pub_raw(&sk);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud(), &nonce, &pub_h, NOW));
    let st = s.on_binary(&p::c2(&pub_h, &p::high_s_twin(&sig), p::solve_reg_pow(&nonce, &pub_h, 4)), &mut ctx(4, &mut ok));
    assert_eq!(st.close, Some(CloseKind::Silent)); assert!(st.send.is_empty());
    let (mut s, nonce) = session(4);
    let mut c = c2_for(&sk, &nonce, 4); c.push(0);
    assert_eq!(s.on_binary(&c, &mut ctx(4, &mut ok)).close, Some(CloseKind::Silent));
}

#[test]
fn capacity_refusals_map_to_reasons_and_only_after_valid_signature() {
    for (adm, reason, ra) in [(Admit::Full { retry_after_s: 30 }, 1u8, 30u16), (Admit::RateLimited { retry_after_s: 5 }, 3, 5), (Admit::IpLimit { retry_after_s: 0 }, 4, 0)] {
        let (mut s, nonce) = session(4);
        let mut a = move |_: &[u8; 32]| adm;
        let st = s.on_binary(&c2_for(&key("h"), &nonce, 4), &mut ctx(4, &mut a));
        assert_eq!(st.send, vec![p::c7(reason, ra)]); assert_eq!(st.close, Some(CloseKind::AfterFloor));
    }
}

fn open_session(entries: &[([u8; 32], u64)]) -> ControlSession {
    let (mut s, nonce) = session(4);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    s.on_binary(&c2_for(&key("h"), &nonce, 4), &mut ctx(4, &mut ok));
    s.on_binary(&p::c8(entries.len() as u16), &mut ctx(4, &mut ok));
    for (k, u) in entries { s.on_binary(&p::c6(k, *u), &mut ctx(4, &mut ok)); }
    s
}

#[test]
fn sync_installs_table_atomically_and_merges_to_larger_until() {
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let s = open_session(&[(a, NOW + 9_000), (a, NOW + 5_000), (b, NOW - 1)]); // larger first: a later smaller value must not shorten it
    assert_eq!(s.phase(), Phase::Open);
    assert!(s.is_revoked(&a, NOW + 8_999)); assert!(!s.is_revoked(&a, NOW + 9_000)); // valid only while now < until
    assert!(!s.is_revoked(&b, NOW)); assert_eq!(s.revocation_count(), 1); // expired entry ignored but counted
}

#[test]
fn count_over_1024_closes_before_reading_entries() {
    let (mut s, nonce) = session(4);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    s.on_binary(&c2_for(&key("h"), &nonce, 4), &mut ctx(4, &mut ok));
    let st = s.on_binary(&p::c8(1025), &mut ctx(4, &mut ok));
    assert_eq!(st.close, Some(CloseKind::Silent));
    let (mut s, nonce) = session(4);
    s.on_binary(&c2_for(&key("h"), &nonce, 4), &mut ctx(4, &mut ok));
    assert_eq!(s.on_binary(&p::c8(1024), &mut ctx(4, &mut ok)).close, None);
}

#[test]
fn c6_until_bound_is_in_milliseconds() {
    let k = [3u8; 32];
    let bound = NOW + TTL as u64 * 1000 + 86_400_000;
    let s = open_session(&[(k, bound)]); assert!(s.is_revoked(&k, NOW));
    let (mut s, nonce) = session(4);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    s.on_binary(&c2_for(&key("h"), &nonce, 4), &mut ctx(4, &mut ok));
    s.on_binary(&p::c8(1), &mut ctx(4, &mut ok));
    let st = s.on_binary(&p::c6(&k, bound + 1), &mut ctx(4, &mut ok));
    assert_eq!(st.close, Some(CloseKind::Silent));
}

#[test]
fn live_c6_after_open_emits_revoke_and_c2_style_garbage_closes() {
    let mut s = open_session(&[]);
    let mut ok = |_: &[u8; 32]| Admit::Ok;
    let k = [9u8; 32];
    s.on_binary(&p::c6(&k, NOW + 9000), &mut ctx(4, &mut ok));
    let st = s.on_binary(&p::c6(&k, NOW + 1000), &mut ctx(4, &mut ok));
    assert_eq!(st.events, vec![Event::Revoke { app_key_hash: k }]); assert!(s.is_revoked(&k, NOW + 8999), "live C6 never shortens");
    let c = [7u8; 16];
    assert_eq!(s.on_binary(&p::c5(&c), &mut ctx(4, &mut ok)).events, vec![Event::Reject { conn_id: c }]);
    assert_eq!(s.on_binary(&p::c10(&c), &mut ctx(4, &mut ok)).events, vec![Event::Paired { conn_id: c }]);
    assert_eq!(s.on_binary(&[0x02, 1], &mut ctx(4, &mut ok)).close, Some(CloseKind::Silent));
}

#[test]
fn text_frame_closes() {
    let (mut s, _) = session(4);
    assert_eq!(s.on_bad_frame().close, Some(CloseKind::Silent));
    assert_eq!(s.phase(), Phase::Closed);
}
