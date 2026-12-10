use relay_core::ptoken::*;
use std::net::IpAddr;

fn r(n: u8) -> [u8; 32] { [n; 32] }
fn ip(s: &str) -> IpPrefix { ip_prefix(s.parse::<IpAddr>().unwrap()) }
const END: u64 = 10_000_000;
const OFFER: u64 = 300_000;

fn tab() -> PairingTable { PairingTable::new() }
fn take(t: &mut PairingTable, n: u8, now: u64, addr: &str) -> Result<Lease, Deny> { t.reserve(r(n), now, END, OFFER, ip(addr)) }

#[test]
fn only_one_of_two_concurrent_admissions_wins() {
    let mut t = tab();
    assert!(take(&mut t, 1, 100, "10.0.0.1").is_ok());
    assert_eq!(take(&mut t, 1, 100, "10.0.1.1"), Err(Deny::Busy));
}

#[test]
fn unclaimed_reservation_returns_to_free_after_15s_without_counting() {
    let mut t = tab();
    let l = take(&mut t, 1, 0, "10.0.0.1").unwrap();
    t.tick(14_999);
    assert_eq!(t.state(&r(1)), Some(State::Reserved));
    t.tick(15_000);
    assert_eq!(t.state(&r(1)), Some(State::Free));
    assert!(!t.pipe_established(&l, 15_001), "a stale lease cannot revive the attempt");
    // not counted as failed: more than five unclaimed cycles in a row never exhaust the token by failures
    for i in 0..8u64 { let n = 20_000 + i * 20_000; assert!(take(&mut t, 1, n, &format!("10.{}.0.1", i + 1)).is_ok(), "cycle {i}"); t.tick(n + 15_000); }
}

#[test]
fn pipe_extends_lease_to_offer_end_and_commit_is_final() {
    let mut t = tab();
    let l = take(&mut t, 1, 0, "10.0.0.1").unwrap();
    assert!(t.pipe_established(&l, 14_000));
    t.tick(200_000);
    assert_eq!(t.state(&r(1)), Some(State::Active), "longer than 15 s: a human is comparing numbers");
    assert!(t.paired(&l));
    assert_eq!(t.state(&r(1)), Some(State::Committed));
    assert_eq!(take(&mut t, 1, 400_000, "10.9.9.9"), Err(Deny::Busy), "a committed token is never reusable");
    t.tick(OFFER + 1);
    assert_eq!(t.state(&r(1)), Some(State::Committed));
}

#[test]
fn active_lease_expiry_counts_as_one_failed_attempt() {
    let mut t = tab();
    let l = take(&mut t, 1, 0, "10.0.0.1").unwrap();
    assert!(t.pipe_established(&l, 1_000));
    t.tick(OFFER);
    assert_eq!(t.state(&r(1)), Some(State::Free));
    // four more expired leases make five failures: the next admission finds the token exhausted
    let mut now = OFFER + 4_000;
    for i in 1..5u64 {
        let l = take(&mut t, 1, now, &format!("10.{i}.0.1")).unwrap_or_else(|e| panic!("attempt {i}: {e:?}"));
        assert!(t.pipe_established(&l, now + 1));
        now += OFFER + 4_000;
        t.tick(now - 4_000);
    }
    assert_eq!(take(&mut t, 1, now, "11.0.0.1"), Err(Deny::Exhausted), "five expired leases = five failed attempts");
}

#[test]
fn five_failed_attempts_exhaust_the_token() {
    let mut t = tab();
    let mut now = 0u64;
    for i in 0..5u64 {
        let l = take(&mut t, 1, now, &format!("10.{i}.0.1")).unwrap_or_else(|e| panic!("attempt {i}: {e:?}"));
        assert!(t.pipe_established(&l, now + 1));
        t.pipe_closed(&l);
        now += 4_000;
    }
    assert_eq!(take(&mut t, 1, now, "11.0.0.1"), Err(Deny::Exhausted));
    assert_eq!(t.state(&r(1)), Some(State::Exhausted));
    assert_eq!(take(&mut t, 1, now + 100_000, "11.0.0.2"), Err(Deny::Exhausted));
}

#[test]
fn twenty_admissions_exhaust_even_without_progress() {
    let mut t = tab();
    let mut now = 0u64;
    let mut ok = 0;
    for i in 0..40u64 {
        let addr = format!("10.{}.{}.1", i % 200, i / 200 + 1);
        match take(&mut t, 1, now, &addr) {
            Ok(l) => { ok += 1; t.closed_before_pipe(&l); }
            Err(e) => { assert_eq!(e, Deny::Exhausted); break; }
        }
        now += 3_000;
    }
    assert_eq!(ok, 20);
}

#[test]
fn second_admission_inside_three_seconds_is_refused() {
    let mut t = tab();
    let l = take(&mut t, 1, 1_000, "10.0.0.1").unwrap();
    t.closed_before_pipe(&l);
    assert_eq!(take(&mut t, 1, 3_999, "10.0.0.2"), Err(Deny::TooSoon));
    assert!(take(&mut t, 1, 4_000, "10.0.0.2").is_ok());
}

#[test]
fn same_prefix_gets_three_admissions_per_token() {
    let mut t = tab();
    let mut now = 0;
    for i in 0..3 { let l = take(&mut t, 1, now, &format!("10.0.0.{}", i + 1)).unwrap(); t.closed_before_pipe(&l); now += 3_000; }
    assert_eq!(take(&mut t, 1, now, "10.0.0.200"), Err(Deny::PrefixLimit));
    assert!(take(&mut t, 1, now, "10.0.1.1").is_ok(), "another /24 is a different bucket");
}

#[test]
fn ipv6_prefix_is_a_slash_48() {
    assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:ffff::9"));
    assert_ne!(ip("2001:db8:1::1"), ip("2001:db8:2::1"));
    assert_ne!(ip("10.0.0.1"), ip("10.0.1.1"));
}

#[test]
fn stale_events_do_not_touch_a_newer_attempt() {
    let mut t = tab();
    let old = take(&mut t, 1, 0, "10.0.0.1").unwrap();
    t.closed_before_pipe(&old);
    let new = take(&mut t, 1, 3_000, "10.0.1.1").unwrap();
    assert!(!t.pipe_established(&old, 3_100));
    t.closed_before_pipe(&old);
    t.pipe_closed(&old);
    assert!(!t.paired(&old));
    assert_eq!(t.state(&r(1)), Some(State::Reserved));
    assert!(t.pipe_established(&new, 3_200));
}

#[test]
fn closing_before_pipe_frees_immediately_and_is_not_a_failure() {
    let mut t = tab();
    let l = take(&mut t, 1, 0, "10.0.0.1").unwrap();
    t.closed_before_pipe(&l);
    assert_eq!(t.state(&r(1)), Some(State::Free));
    for i in 0..6u64 {
        let l = take(&mut t, 1, 3_000 * (i + 1), &format!("10.{}.5.5", i + 1)).unwrap();
        t.closed_before_pipe(&l);
    }
}

#[test]
fn table_is_capped_at_64_and_full_table_refuses_new_tokens_only() {
    let mut t = tab();
    for n in 0..64u8 { assert!(take(&mut t, n, 0, "10.0.0.1").is_ok(), "{n}"); }
    assert_eq!(take(&mut t, 200, 10, "10.0.0.1"), Err(Deny::TableFull));
    assert_eq!(take(&mut t, 3, 10, "10.0.0.1"), Err(Deny::Busy), "known tokens still answer normally");
}

#[test]
fn expired_entries_are_purged_to_make_room() {
    let mut t = PairingTable::new();
    for n in 0..64u8 { assert!(t.reserve(r(n), 0, 1_000, 1_000, ip("10.0.0.1")).is_ok()); }
    for n in 0..64u8 { assert!(t.paired(&Lease { token_ref: r(n), serial: 0 }) == false); }
    assert!(t.reserve(r(100), 20_000, 30_000, 30_000, ip("10.0.0.1")).is_ok(), "all old entries ended");
    assert_eq!(t.len(), 1);
}

#[test]
fn a_token_past_its_end_is_refused() {
    let mut t = tab();
    assert_eq!(t.reserve(r(1), END, END, OFFER, ip("10.0.0.1")), Err(Deny::Expired));
}
