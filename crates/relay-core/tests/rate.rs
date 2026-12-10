use relay_core::rate::*;

#[test]
fn bucket_allows_burst_then_throttles_to_rate() {
    let mut b = TokenBucket::new(2_000_000, 8_000_000, 0);
    assert!(b.take(0, 8_000_000), "full burst at once");
    assert!(!b.take(0, 1), "empty floor");
    assert!(b.take(1_000, 2_000_000), "one second refills exactly the rate");
    assert!(!b.take(1_000, 1));
    assert!(!b.take(1_400, 1_000_000), "0.4 s = 0.8 MB is not enough for 1 MB");
    assert!(b.take(1_500, 1_000_000));
}

#[test]
fn bucket_never_exceeds_burst_and_ignores_clock_going_back() {
    let mut b = TokenBucket::new(1000, 5000, 0);
    assert!(b.take(10_000_000, 0));
    assert_eq!(b.level(), 5000);
    assert!(b.take(10_000_000, 5000));
    assert!(!b.take(5_000, 1), "an earlier timestamp refills nothing");
    assert!(!b.take(10_001_000, 2000), "only one second has really passed since the last take");
    assert!(b.take(10_001_000, 1000));
}

#[test]
fn bucket_a_single_oversized_message_never_fits() {
    let mut b = TokenBucket::new(1_000_000, 100, 0);
    assert!(!b.take(0, 101));
    assert!(b.take(0, 100));
}

fn roomy() -> Caps { Caps { max_keys: 1000, per_group1: 1000, per_group2: 1000 } }

#[test]
fn bucket_with_a_small_rate_fills_exactly_at_its_rate_even_when_called_every_millisecond() {
    let mut b = TokenBucket::new(5, 5, 0);
    assert!(b.take(0, 5));
    for t in 1..=999 { assert!(b.take(t, 0)); }
    assert_eq!(b.level(), 4, "999 ms at 5/s = 4.995 units: four whole units, the fraction is carried");
    assert!(b.take(1_000, 5), "one second later exactly the rate is back");
    assert!(!b.take(1_000, 1));
    // the same holds at the default-sized rate with the clock polled every millisecond
    let mut b = TokenBucket::new(1_500, 1_500, 0);
    assert!(b.take(0, 1_500));
    for t in 1..=2_000 { assert!(b.take(t, 0)); }
    assert_eq!(b.level(), 1_500, "capped at burst after two seconds");
    let mut b = TokenBucket::new(1_500, 10_000, 0);
    assert!(b.take(0, 10_000));
    for t in 1..=1_000 { assert!(b.take(t, 0)); }
    assert_eq!(b.level(), 1_500, "no unit lost to rounding over a second of 1 ms polls");
}

#[test]
fn bucket_arithmetic_cannot_overflow() {
    let mut b = TokenBucket::new(u64::MAX, u64::MAX, 0);
    assert!(b.take(0, u64::MAX));
    assert!(b.take(u64::MAX, 1));
    // a product that overflows 64 bits but stays below the burst must be refilled exactly (no saturation)
    let burst = 1_000_000_000_000_000_000u64;
    let mut d = TokenBucket::new(u64::MAX, burst, 0);
    assert!(d.take(0, burst));
    assert!(d.take(2, 0));
    let want = ((2u128 * u64::MAX as u128) / 1000) as u64;
    assert!(want < burst);
    assert_eq!(d.level(), want, "exact refill through a 128-bit product");
    let mut c = TokenBucket::new(1_000_000, 5, 0);
    assert!(c.take(0, 5));
    assert!(c.take(u64::MAX / 2, 5));
}

#[test]
fn window_counts_per_key_and_slides() {
    let mut w = WindowLimiter::<u8>::new(3, 60_000, roomy());
    for t in [0, 10, 20] { assert!(w.allow(&1, 0, 0, t)); }
    assert!(!w.allow(&1, 0, 0, 30), "fourth inside the window");
    assert!(w.allow(&2, 0, 0, 30), "other keys have their own count");
    assert!(w.allow(&1, 0, 0, 60_000), "the first one left the window at exactly 60 s");
    assert!(w.allow(&1, 0, 0, 60_010));
    assert!(!w.allow(&1, 0, 0, 60_015), "three inside the window again (20, 60000, 60010)");
    assert!(w.allow(&1, 0, 0, 60_020), "the event at 20 just left");
}

#[test]
fn refused_events_are_not_recorded() {
    let mut w = WindowLimiter::<u8>::new(1, 1000, roomy());
    assert!(w.allow(&1, 0, 0, 0));
    for t in 1..50 { assert!(!w.allow(&1, 0, 0, t * 10)); }
    assert!(w.allow(&1, 0, 0, 1000), "hammering while refused must not extend the penalty");
}

#[test]
fn key_table_is_bounded_and_expired_keys_make_room() {
    let mut w = WindowLimiter::<u32>::new(1, 1000, Caps { max_keys: 4, per_group1: 100, per_group2: 100 });
    for k in 0..4 { assert!(w.allow(&k, k as u64, k as u64, 0)); }
    assert!(!w.allow(&99, 99, 99, 10), "full of live keys: a new key is refused");
    assert!(w.allow(&99, 99, 99, 2_000), "expired keys left, room again");
    assert!(w.keys() <= 4);
}

#[test]
fn one_address_block_cannot_fill_the_table_for_everyone_else() {
    // table of 1000 keys, level-1 groups hold at most 8 keys, level-2 groups at most 50 (5 %)
    let mut w = WindowLimiter::<u32>::new(60, 60_000, Caps { max_keys: 1000, per_group1: 8, per_group2: 50 });
    let mut taken = 0;
    for k in 0..100_000u32 { // one /32-like block (g2 = 7) containing many small level-1 groups
        if w.allow(&k, 1_000 + (k / 8) as u64, 7, 1) { taken += 1; }
    }
    assert_eq!(taken, 50, "the whole block got its 5 % share and no more");
    for k in 0..900u32 { assert!(w.allow(&(1_000_000 + k), 5_000 + (k / 8) as u64, 100 + (k / 40) as u64, 2), "other blocks still enter ({k})"); }
    // one level-1 group (one /24 or /48) holds at most 8 keys
    let mut w2 = WindowLimiter::<u32>::new(60, 60_000, Caps { max_keys: 1000, per_group1: 8, per_group2: 500 });
    let n = (0..100u32).filter(|k| w2.allow(k, 1, 1, 0)).count();
    assert_eq!(n, 8);
}

#[test]
fn a_new_key_in_a_full_table_does_not_cost_a_table_scan() {
    let n = 50_000usize;
    let mut w = WindowLimiter::<u32>::new(5, 60_000, Caps { max_keys: n, per_group1: n, per_group2: n });
    for k in 0..n as u32 { assert!(w.allow(&k, k as u64, k as u64, 1)); }
    assert_eq!(w.keys(), n);
    let before = w.work();
    for k in 0..200u32 { assert!(!w.allow(&(n as u32 + k), 0, 0, 2), "table full of live keys: refused"); }
    let per_call = (w.work() - before) as f64 / 200.0;
    assert!(per_call <= 4.0, "refusing a new key at a full table took {per_call} steps per call (table size {n})");
}

#[test]
fn everything_expiring_at_once_is_drained_in_bounded_slices_never_in_one_call() {
    let n = 20_000usize;
    let mut w = WindowLimiter::<u32>::new(5, 60_000, Caps { max_keys: n, per_group1: n, per_group2: n });
    for k in 0..n as u32 { for e in 0..3u64 { assert!(w.allow(&k, k as u64, k as u64, 1 + e)); } }
    assert_eq!(w.queued(), 3 * n);
    // the whole table is past its window; one request must not pay for it
    let before = w.work();
    assert!(w.allow(&5_000_000, 1, 1, 70_000));
    let one_call = w.work() - before;
    assert!(one_call <= 40, "one request after a mass expiry did {one_call} steps");
    // a request for a key whose own events expired sees the right count at once, without waiting for housekeeping
    // key 19_999 sits at the very end of the queue: housekeeping has not reached it, only its own trim can help
    let last = n as u32 - 1;
    for _ in 0..5 { assert!(w.allow(&last, last as u64, last as u64, 70_001), "its old events are gone, so the full limit is available again"); }
    assert!(!w.allow(&last, last as u64, last as u64, 70_002));
    // housekeeping drains the rest in slices of a fixed size
    let mut ticks = 0;
    loop {
        let before = w.work();
        let d = w.maintain(70_003, 1_000);
        assert!(w.work() - before <= 1_000 + 1, "a housekeeping slice stays within its budget");
        ticks += 1;
        if d == 0 { break; }
        assert!(ticks < 200, "drain does not finish");
    }
    assert!(w.keys() <= 3, "only the keys used after the expiry are left, got {}", w.keys());
}

#[test]
fn a_full_table_of_expired_keys_still_admits_a_new_key() {
    let mut w = WindowLimiter::<u32>::new(2, 1_000, Caps { max_keys: 500, per_group1: 500, per_group2: 500 });
    for k in 0..500u32 { assert!(w.allow(&k, k as u64, k as u64, 0)); }
    assert!(!w.allow(&9_999, 1, 1, 10));
    assert!(w.allow(&9_999, 1, 1, 2_000), "everything expired: room is made inline, bounded");
}

#[test]
fn zero_limit_refuses_everything() {
    let mut w = WindowLimiter::<u8>::new(0, 1000, roomy());
    assert!(!w.allow(&1, 0, 0, 0));
    assert_eq!(w.keys(), 0);
}

#[test]
fn ip_keys_group_addresses_into_the_expected_blocks() {
    let k = |s: &str| ip_keys(s.parse().unwrap());
    let (a, a1, a2) = k("10.1.2.3"); let (b, b1, b2) = k("10.1.2.4"); let (_c, c1, c2) = k("10.1.9.9"); let (_d, d1, d2) = k("10.2.0.1");
    assert_ne!(a, b); assert_eq!(a1, b1); assert_eq!(a2, b2);
    assert_ne!(a1, c1); assert_eq!(a2, c2);
    assert_ne!(a1, d1); assert_ne!(a2, d2);
    let (p, p1, p2) = k("2001:db8:1:2::1"); let (q, q1, q2) = k("2001:db8:1:2:ffff::9"); let (r, r1, r2) = k("2001:db8:1:3::1"); let (_s, s1, s2) = k("2001:db8:2::1"); let (_t, _t1, t2) = k("2001:db9::1");
    assert_eq!(p, q, "same /64 is one key"); assert_eq!(p1, q1); assert_eq!(p2, q2);
    assert_ne!(p, r); assert_eq!(p1, r1, "same /48"); assert_eq!(p2, r2);
    assert_ne!(p1, s1); assert_eq!(p2, s2, "same /32");
    assert_ne!(p2, t2);
    assert_ne!(k("0.0.0.1").1, k("::1").1, "v4 and v6 groups never collide");
}

#[test]
fn a_slash_44_of_ipv6_cannot_take_more_than_its_groups_allow() {
    // 16 /48s inside one /44, each wanting 65536 /64s: with per-/48 cap 256 and per-/32 share 5 % of 1M keys
    let caps = Caps::with_share(1_000_000, 5);
    assert_eq!(caps.per_group2, 50_000);
    let mut w = WindowLimiter::<[u8; 9]>::new(60, 60_000, caps);
    let mut taken = 0usize;
    for f48 in 0..16u32 { for i in 0..2_000u32 {
        let ip: std::net::IpAddr = format!("2001:db8:{:x}:{:x}::1", f48, i).parse().unwrap();
        let (k, g1, g2) = ip_keys(ip);
        if w.allow(&k, g1, g2, 1) { taken += 1; }
    } }
    assert_eq!(taken, 16 * 256, "each /48 stops at 256 keys: 4096 for the whole /44, far below the table");
    let (k, g1, g2) = ip_keys("2600:1::1".parse().unwrap());
    assert!(w.allow(&k, g1, g2, 2), "an unrelated address still gets in");
}

#[test]
fn expired_keys_give_their_block_places_back() {
    let mut w = WindowLimiter::<u32>::new(1, 1_000, Caps { max_keys: 100, per_group1: 2, per_group2: 2 });
    assert!(w.allow(&1, 5, 9, 0)); assert!(w.allow(&2, 5, 9, 0));
    assert!(!w.allow(&3, 5, 9, 10), "block is at its cap while the keys are live");
    assert!(w.allow(&3, 5, 9, 1_500), "both keys expired: the block has room again");
    assert!(w.allow(&4, 5, 9, 1_500));
    assert!(!w.allow(&5, 5, 9, 1_501));
}

#[test]
fn a_full_table_whose_front_events_belong_to_one_busy_key_still_makes_room() {
    // 60 events of key 0 sit at the front of the queue; the other 59 keys fill the table. Everything has expired.
    let mut w = WindowLimiter::<u32>::new(60, 1_000, Caps { max_keys: 60, per_group1: 100, per_group2: 100 });
    for _ in 0..60 { assert!(w.allow(&0, 0, 0, 0)); }
    for k in 1..60u32 { assert!(w.allow(&k, k as u64, k as u64, 1)); }
    assert!(!w.allow(&1_000, 500, 500, 2), "full of live keys");
    assert!(w.allow(&1_000, 500, 500, 2_000), "a bigger inline pass frees room even though 32 events free no key");
}

#[test]
fn draining_an_event_the_key_already_trimmed_never_removes_a_newer_one() {
    let mut w = WindowLimiter::<u16>::new(2, 1_000, roomy());
    for k in 100..160u16 { assert!(w.allow(&k, k as u64, k as u64, 0)); } // 60 older events ahead of key 1 in the queue
    assert!(w.allow(&1, 0, 0, 0));
    // the inline pass only reaches 32 events, so key 1's old event is still queued when its own trim removes it
    assert!(w.allow(&1, 0, 0, 1_500), "own trim removed the old event, this one is new");
    w.maintain(1_501, 1_000); // drains everything, including the stale queue entry of key 1
    assert!(w.allow(&1, 0, 0, 1_503));
    assert!(!w.allow(&1, 0, 0, 1_504), "the event at 1500 is still counted: 1500 and 1503 are two events");
}

#[test]
fn share_arithmetic_cannot_overflow() {
    let c = Caps::with_share(usize::MAX / 5 + 1, 5);
    assert_eq!(c.per_group2 as u128, (usize::MAX as u128 / 5 + 1) * 5 / 100);
    assert_eq!(Caps::with_share(1_000, 500).per_group2, 1_000, "a share above 100 % is clamped to the whole table");
    assert_eq!(Caps::with_share(10, 0).per_group2, 1, "never zero");
}
