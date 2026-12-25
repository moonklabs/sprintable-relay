use relay_core::host::*;
use relay_core::ptoken::{ip_prefix, Deny, State};
use std::cell::Cell;

struct Ctl { open: bool, revoked: Vec<[u8; 32]>, last: u64 }
impl ControlView for Ctl {
    fn is_open(&self) -> bool { self.open }
    fn is_revoked(&self, k: &[u8; 32], _now: u64) -> bool { self.revoked.contains(k) }
    fn last_revoked_ms(&self) -> u64 { self.last }
}
fn open() -> Ctl { Ctl { open: true, revoked: vec![], last: 0 } }
thread_local! { static CTR: Cell<u64> = Cell::new(1); }
fn rnd(b: &mut [u8]) { CTR.with(|c| { let mut x = c.get(); for v in b.iter_mut() { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *v = (x >> 33) as u8; } c.set(x); }); }
fn k(n: u8) -> [u8; 32] { [n; 32] }
fn req(akh: u8, mono: u64) -> AdmitReq {
    AdmitReq { now_ms: 1_000_000 + mono, mono_ms: mono, token_app_key_hash: k(akh), app_key_hash: k(akh),
        token_exp_ms: 1_000_000 + 10_000_000, token_nbf_ms: 1_000_000 - 1000, pairing_ref: [0; 32], ip: ip_prefix("10.0.0.1".parse().unwrap()) }
}
fn preq(pref: u8, mono: u64, addr: &str) -> AdmitReq {
    AdmitReq { token_app_key_hash: [0; 32], app_key_hash: k(99), pairing_ref: k(pref), ip: ip_prefix(addr.parse().unwrap()), ..req(99, mono) }
}

#[test]
fn general_admission_makes_c4_with_app_key_hash_and_fresh_ids() {
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    let b = h.admit(&open(), &mut rnd, &req(2, 1)).unwrap();
    assert_eq!(a.c4.len(), 81);
    assert_eq!(a.c4[0], 0x04);
    assert_eq!(&a.c4[1..17], &a.conn_id);
    assert_eq!(&a.c4[17..49], &a.cap);
    assert_eq!(&a.c4[49..81], &k(1));
    assert_ne!(a.conn_id, b.conn_id);
    assert_ne!(a.cap, b.cap);
    assert_eq!(h.waiting(), 2);
}

#[test]
fn closed_control_or_revoked_key_is_refused_at_insertion() {
    let mut h = HostEntry::new(8);
    assert_eq!(h.admit(&Ctl { open: false, revoked: vec![], last: 0 }, &mut rnd, &req(1, 0)).unwrap_err(), Refuse::NotOpen);
    let revoked = Ctl { open: true, revoked: vec![k(1)], last: 0 };
    assert_eq!(h.admit(&revoked, &mut rnd, &req(1, 0)).unwrap_err(), Refuse::Revoked);
    assert!(h.admit(&revoked, &mut rnd, &req(2, 0)).is_ok());
    assert_eq!(h.slot_count(), 1, "refusals leave no slot");
}

#[test]
fn waiting_incoming_counts_against_host_pipes() {
    let mut h = HostEntry::new(3);
    for i in 0..3 { h.admit(&open(), &mut rnd, &req(i + 1, i as u64)).unwrap(); }
    assert_eq!(h.admit(&open(), &mut rnd, &req(9, 5)).unwrap_err(), Refuse::HostFull);
}

#[test]
fn two_slots_per_app_key_and_a_close_frees_one() {
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    h.admit(&open(), &mut rnd, &req(1, 1)).unwrap();
    assert_eq!(h.admit(&open(), &mut rnd, &req(1, 2)).unwrap_err(), Refuse::AppKeyFull);
    assert!(h.closed(&a.conn_id));
    assert!(h.admit(&open(), &mut rnd, &req(1, 3)).is_ok());
}

#[test]
fn thirty_new_per_minute_then_window_slides() {
    let mut h = HostEntry::new(1000);
    for i in 0..30u8 { let g = h.admit(&open(), &mut rnd, &req(i + 1, i as u64 * 100)).unwrap(); h.closed(&g.conn_id); }
    assert_eq!(h.admit(&open(), &mut rnd, &req(50, 3_500)).unwrap_err(), Refuse::Rate);
    assert!(h.admit(&open(), &mut rnd, &req(50, 60_000)).is_ok(), "first admission left the window at 60 s");
}

#[test]
fn claim_is_single_use() {
    let mut h = HostEntry::new(8);
    let g = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    assert_eq!(h.expected_cap(&g.conn_id), Some(g.cap));
    assert!(h.pipe_established(&g.conn_id, 10));
    assert!(!h.pipe_established(&g.conn_id, 11), "second host socket for the same conn_id");
    assert_eq!(h.expected_cap(&g.conn_id), None, "cap cannot be used twice");
    assert!(!h.pipe_established(&[7; 16], 12));
}

#[test]
fn half_open_slot_dies_at_fifteen_seconds_and_pipe_slot_stays() {
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    let b = h.admit(&open(), &mut rnd, &req(2, 0)).unwrap();
    assert!(h.pipe_established(&b.conn_id, 100));
    assert!(h.tick(14_999).is_empty());
    assert_eq!(h.tick(15_000), vec![a.conn_id]);
    assert_eq!(h.slot_count(), 1);
}

#[test]
fn pipe_closes_when_its_token_ends() {
    let mut h = HostEntry::new(8);
    let mut r = req(1, 0); r.token_exp_ms = r.now_ms + 20_000;
    let g = h.admit(&open(), &mut rnd, &r).unwrap();
    assert!(h.pipe_established(&g.conn_id, 100));
    assert!(h.tick(19_999).is_empty());
    assert_eq!(h.tick(20_000), vec![g.conn_id]);
}

#[test]
fn revocation_closes_waiting_and_established_slots_of_that_key_only() {
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    let a2 = h.admit(&open(), &mut rnd, &req(1, 1)).unwrap();
    let b = h.admit(&open(), &mut rnd, &req(2, 2)).unwrap();
    assert!(h.pipe_established(&a2.conn_id, 5));
    let mut gone = h.close_for_app_key(&k(1)); gone.sort();
    let mut want = vec![a.conn_id, a2.conn_id]; want.sort();
    assert_eq!(gone, want);
    assert_eq!(h.slot_count(), 1);
    assert_eq!(h.expected_cap(&b.conn_id), Some(b.cap));
}

#[test]
fn pairing_admission_uses_pairing_ref_in_c4_and_reserves_atomically() {
    let mut h = HostEntry::new(8);
    let g = h.admit(&open(), &mut rnd, &preq(5, 0, "10.0.0.1")).unwrap();
    assert_eq!(g.kind, Kind::Pairing);
    assert_eq!(&g.c4[49..81], &k(5), "C4 field on a pairing connection is pairing_ref");
    assert_eq!(h.pairing_state(&k(5)), Some(State::Reserved));
    assert_eq!(h.admit(&open(), &mut rnd, &preq(5, 10, "10.0.1.1")).unwrap_err(), Refuse::Pairing(Deny::Busy));
    assert_eq!(h.slot_count(), 1, "the losing A2 left no slot");
}

#[test]
fn pairing_lease_follows_the_slot() {
    let mut h = HostEntry::new(8);
    let g = h.admit(&open(), &mut rnd, &preq(5, 0, "10.0.0.1")).unwrap();
    assert_eq!(h.tick(15_000), vec![g.conn_id]);
    assert_eq!(h.pairing_state(&k(5)), Some(State::Free), "unclaimed: back to FREE");
    let g2 = h.admit(&open(), &mut rnd, &preq(5, 16_000, "10.0.1.1")).unwrap();
    assert!(h.pipe_established(&g2.conn_id, 16_100));
    assert_eq!(h.pairing_state(&k(5)), Some(State::Active));
    assert!(h.tick(200_000).is_empty());
    assert!(h.paired(&g2.conn_id));
    assert_eq!(h.pairing_state(&k(5)), Some(State::Committed));
    assert!(h.closed(&g2.conn_id));
    assert_eq!(h.pairing_state(&k(5)), Some(State::Committed), "closing after C10 does not undo the commit");
}

#[test]
fn pairing_refusals_do_not_consume_the_token() {
    let mut h = HostEntry::new(1);
    h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    assert_eq!(h.admit(&open(), &mut rnd, &preq(5, 1, "10.0.0.1")).unwrap_err(), Refuse::HostFull);
    assert_eq!(h.pairing_state(&k(5)), None, "no reservation was made when the host was full");
}

#[test]
fn pairing_token_is_not_subject_to_revocation_by_app_key() {
    let mut h = HostEntry::new(8);
    let c = Ctl { open: true, revoked: vec![k(99)], last: 0 };
    assert!(h.admit(&c, &mut rnd, &preq(5, 0, "10.0.0.1")).is_ok());
}

#[test]
fn established_pairing_pipe_closed_without_c10_counts_as_failed_attempt() {
    let mut h = HostEntry::new(8);
    let mut now = 0u64;
    for i in 0..5u64 {
        let g = h.admit(&open(), &mut rnd, &preq(5, now, &format!("10.{i}.0.1"))).unwrap_or_else(|e| panic!("attempt {i}: {e:?}"));
        assert!(h.pipe_established(&g.conn_id, now + 1));
        assert!(h.closed(&g.conn_id));
        now += 4_000;
    }
    assert_eq!(h.admit(&open(), &mut rnd, &preq(5, now, "11.0.0.1")).unwrap_err(), Refuse::Pairing(Deny::Exhausted));
}

#[test]
fn colliding_conn_id_is_redrawn() {
    use std::collections::VecDeque;
    let mut q: VecDeque<[u8; 16]> = VecDeque::from(vec![[1; 16], [1; 16], [2; 16]]);
    let mut script = move |b: &mut [u8]| { if b.len() == 16 { b.copy_from_slice(&q.pop_front().unwrap()); } else { b.fill(0xAA); } };
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut script, &req(1, 0)).unwrap();
    let b = h.admit(&open(), &mut script, &req(2, 1)).unwrap();
    assert_eq!(a.conn_id, [1; 16]);
    assert_eq!(b.conn_id, [2; 16], "a conn_id already in use is never reissued");
    assert_eq!(h.slot_count(), 2);
}

#[test]
fn a_claim_after_the_half_open_window_is_refused_even_before_housekeeping_ran() {
    let mut h = HostEntry::new(8);
    let g = h.admit(&open(), &mut rnd, &req(1, 0)).unwrap();
    assert!(!h.pipe_established(&g.conn_id, 15_000), "15 s have passed since admission");
    assert_eq!(h.slot_count(), 0, "the dead slot is removed, its cap is gone");
    assert_eq!(h.expected_cap(&g.conn_id), None);
}

#[test]
fn a_claim_after_the_token_ended_is_refused() {
    let mut h = HostEntry::new(8);
    let mut r = req(1, 0); r.token_exp_ms = r.now_ms + 5_000;
    let g = h.admit(&open(), &mut rnd, &r).unwrap();
    assert!(!h.pipe_established(&g.conn_id, 5_000));
    assert_eq!(h.slot_count(), 0);
    let g2 = h.admit(&open(), &mut rnd, &req(2, 6_000)).unwrap();
    assert!(h.pipe_established(&g2.conn_id, 6_001));
}

#[test]
fn a_pairing_claim_whose_lease_ran_out_is_refused_and_the_token_returns_to_free() {
    let mut h = HostEntry::new(8);
    let g = h.admit(&open(), &mut rnd, &preq(5, 0, "10.0.0.1")).unwrap();
    // 14.9 s: inside the half-open window, so the slot check passes; the reservation lease is exactly as old as the slot
    assert!(h.pipe_established(&g.conn_id, 14_900));
    assert_eq!(h.pairing_state(&k(5)), Some(State::Active));
    // a lease that expired while the slot object lived on: make the lease older than the slot by re-admitting later
    let mut h = HostEntry::new(8);
    let a = h.admit(&open(), &mut rnd, &preq(6, 0, "10.0.0.1")).unwrap();
    h.pairing.tick(15_000); // the token table's own timer ran, the host's slot timer has not
    assert_eq!(h.pairing_state(&k(6)), Some(State::Free));
    assert!(!h.pipe_established(&a.conn_id, 14_999), "lease already gone: no pipe may stand on it");
    assert_eq!(h.slot_count(), 0);
    assert_eq!(h.pairing_state(&k(6)), Some(State::Free));
}

#[test]
fn an_established_pairing_pipe_is_closed_when_its_lease_ends_before_the_token_frees_up() {
    let mut h = HostEntry::new(8);
    let mut r = preq(7, 0, "10.0.0.1"); r.token_exp_ms = r.now_ms + 3_600_000; // the token outlives the 5-minute offer
    let g = h.admit(&open(), &mut rnd, &r).unwrap();
    assert!(h.pipe_established(&g.conn_id, 1_000));
    assert_eq!(h.pairing_state(&k(7)), Some(State::Active));
    assert!(h.tick(299_999).is_empty(), "still inside the lease");
    let closed = h.tick(300_000);
    assert_eq!(closed, vec![g.conn_id], "the pipe holding the lease is closed by the same tick that frees the token");
    assert_eq!(h.slot_count(), 0);
    assert_eq!(h.pairing_state(&k(7)), Some(State::Free));
    // one failed attempt was counted, and the token is usable again only now that the old pipe is gone
    assert!(h.admit(&open(), &mut rnd, &preq(7, 304_000, "10.0.1.1")).is_ok());
}

#[test]
fn a_token_cannot_be_reused_between_its_lease_end_and_the_close_of_the_old_pipe() {
    // the token lives past the 5-minute offer; nothing has ticked since the lease ended
    let mut h = HostEntry::new(8);
    let mut r = preq(8, 0, "10.0.0.1"); r.token_exp_ms = r.now_ms + 420_000;
    let g = h.admit(&open(), &mut rnd, &r).unwrap();
    assert!(h.pipe_established(&g.conn_id, 1_000));
    let mut again = preq(8, 300_001, "10.0.1.1"); again.token_exp_ms = again.now_ms + 120_000;
    assert!(h.admit(&open(), &mut rnd, &again).is_err(), "the old pipe still stands: no second lease");
    assert_eq!(h.slot_count(), 1);
    assert!(!h.pipe_established(&[9u8; 16], 300_001), "and nothing else can claim for it");
    // once the host tick has closed the old pipe, the token is free again
    assert_eq!(h.tick(300_001), vec![g.conn_id]);
    assert!(h.admit(&open(), &mut rnd, &again).is_ok());
}

#[test]
fn a_pairing_token_issued_before_the_hosts_last_revocation_is_void_one_issued_after_passes() {
    let mut h = HostEntry::new(8);
    let cut = Ctl { open: true, revoked: vec![k(1)], last: 1_000_500 };
    // issued (nbf) before the cut, or at the same millisecond: refused, no slot, no lease taken
    let mut before = preq(7, 0, "10.0.0.1"); before.token_nbf_ms = 1_000_400;
    assert_eq!(h.admit(&cut, &mut rnd, &before).unwrap_err(), Refuse::Revoked);
    let mut same = preq(7, 0, "10.0.0.1"); same.token_nbf_ms = 1_000_500;
    assert_eq!(h.admit(&cut, &mut rnd, &same).unwrap_err(), Refuse::Revoked);
    assert_eq!(h.slot_count(), 0, "a refusal leaves no slot");
    // the new QR (issued after the cut) is a new token: it passes, and the same pairing reference can be used since the refused one took no lease
    let mut after = preq(7, 0, "10.0.0.1"); after.token_nbf_ms = 1_000_501;
    assert!(h.admit(&cut, &mut rnd, &after).is_ok());
}

#[test]
fn a_host_that_never_cut_a_device_refuses_no_pairing_token_by_time() {
    let mut h = HostEntry::new(8);
    let mut r = preq(8, 0, "10.0.0.1"); r.token_nbf_ms = 0;
    assert!(h.admit(&open(), &mut rnd, &r).is_ok(), "last = 0 means no cut: the time rule is off");
}
