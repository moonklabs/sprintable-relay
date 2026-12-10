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

#[test]
fn window_counts_per_key_and_slides() {
    let mut w = WindowLimiter::<u8>::new(3, 60_000, 100);
    for t in [0, 10, 20] { assert!(w.allow(&1, t)); }
    assert!(!w.allow(&1, 30), "fourth inside the window");
    assert!(w.allow(&2, 30), "other keys have their own count");
    assert!(w.allow(&1, 60_000), "the first one left the window at exactly 60 s");
    assert!(w.allow(&1, 60_010));
    assert!(!w.allow(&1, 60_015), "three inside the window again (20, 60000, 60010)");
    assert!(w.allow(&1, 60_020), "the event at 20 just left");
}

#[test]
fn refused_events_are_not_recorded() {
    let mut w = WindowLimiter::<u8>::new(1, 1000, 100);
    assert!(w.allow(&1, 0));
    for t in 1..50 { assert!(!w.allow(&1, t * 10)); }
    assert!(w.allow(&1, 1000), "hammering while refused must not extend the penalty");
}

#[test]
fn key_table_is_bounded_and_prunes_expired_keys() {
    let mut w = WindowLimiter::<u32>::new(1, 1000, 4);
    for k in 0..4 { assert!(w.allow(&k, 0)); }
    assert!(!w.allow(&99, 10), "full of live keys: a new key is refused");
    assert!(w.allow(&99, 2_000), "expired keys were pruned to make room");
    assert!(w.keys() <= 4);
}
