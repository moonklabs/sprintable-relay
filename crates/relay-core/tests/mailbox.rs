//! Mailbox state machine (spec §1.9 / §8-21): every rule below is pinned by a test that fails when the rule is reverted.

use relay_core::mailbox::{blob_alloc, memory_budget, Config, Mailbox, PutDeny, Take, MAX_ENTRIES_LIMIT, MAX_FAILS};

const T0: u64 = 1_000_000;
fn ng(i: u8) -> [u8; 16] { [i; 16] }
fn ad(i: u8) -> [u8; 16] { [0xA0 ^ i; 16] }
fn host(i: u8) -> [u8; 32] { [i; 32] }
/// block shares are lifted here so each test isolates the rule it names (the share tests build their own config)
fn mb(max: usize) -> Mailbox { Mailbox::new(Config { per_block24: max, per_block16: max, ..Config::new(max) }) }
/// put with a ticket that ends exactly when the entry does
fn put(m: &mut Mailbox, now: u64, n: u8, a: u8, h: u8, blob: &[u8]) -> Result<(), PutDeny> {
    m.put(now, ng(n), ad(a), blob, host(h), now + 120_000, h as u64, 1)
}

#[test]
fn a_blob_is_taken_once_with_the_right_address_and_is_gone() {
    let mut m = mb(8);
    put(&mut m, T0, 1, 1, 1, b"sealed").unwrap();
    assert_eq!(m.take(T0 + 1, &ng(1), &ad(1)), Take::Hit(b"sealed".to_vec()));
    // second take: nothing, and the blob is no longer held (spec: gone when taken)
    assert_eq!(m.take(T0 + 2, &ng(1), &ad(1)), Take::Miss);
    assert_eq!(m.blob_len(&ng(1)), None);
    assert_eq!(m.live_len(), 0);
}

#[test]
fn the_same_ticket_cannot_put_twice_not_even_after_the_blob_was_taken() {
    let mut m = mb(8);
    put(&mut m, T0, 1, 1, 1, b"first").unwrap();
    // same n_g, other address: refused, the first stays (no overwrite, no extension)
    assert_eq!(put(&mut m, T0 + 10, 1, 2, 1, b"second"), Err(PutDeny::Replay));
    assert_eq!(m.take(T0 + 11, &ng(1), &ad(1)), Take::Hit(b"first".to_vec()));
    // spent marker keeps the ticket used until it ends
    assert_eq!(put(&mut m, T0 + 12, 1, 1, 1, b"again"), Err(PutDeny::Replay));
    // once the ticket's end has passed the marker is gone and the n_g is free again (its ticket would be expired by then anyway)
    assert_eq!(put(&mut m, T0 + 120_000, 1, 1, 1, b"later"), Ok(()));
}

#[test]
fn an_entry_ends_120_seconds_after_the_put_and_is_dropped() {
    let mut m = mb(8);
    let fixed = m.bytes_in_use();
    put(&mut m, T0, 1, 1, 1, b"x").unwrap();
    assert_eq!(m.take(T0 + 119_999, &ng(1), &[0; 16]), Take::Wrong);
    assert_eq!(m.take(T0 + 120_000, &ng(1), &ad(1)), Take::Miss);
    assert_eq!(m.len(), 0);
    assert_eq!(m.bytes_in_use(), fixed);
}

#[test]
fn four_wrong_then_right_works_five_wrong_then_even_the_right_one_is_refused() {
    let mut m = mb(8);
    put(&mut m, T0, 1, 1, 1, b"x").unwrap();
    for i in 0..(MAX_FAILS - 1) { assert_eq!(m.take(T0 + i as u64, &ng(1), &[i; 16]), Take::Wrong); }
    assert_eq!(m.take(T0 + 10, &ng(1), &ad(1)), Take::Hit(b"x".to_vec()));
    put(&mut m, T0 + 20, 2, 2, 2, b"y").unwrap();
    for i in 0..(MAX_FAILS - 1) { assert_eq!(m.take(T0 + 20, &ng(2), &[i; 16]), Take::Wrong); }
    assert_eq!(m.take(T0 + 21, &ng(2), &[9; 16]), Take::Exhausted); // the fifth wrong one discards the offer
    assert_eq!(m.blob_len(&ng(2)), None);
    assert_eq!(m.take(T0 + 22, &ng(2), &ad(2)), Take::Miss); // the sixth try fails even with the right address
}

#[test]
fn wrong_tries_are_counted_per_n_g_not_per_address_and_not_after_the_entry_is_spent() {
    let mut m = mb(8);
    put(&mut m, T0, 1, 1, 1, b"x").unwrap();
    // one new address per try: still five
    for i in 0..4u8 { assert_eq!(m.take(T0, &ng(1), &[0x50 + i; 16]), Take::Wrong); }
    assert_eq!(m.fails(&ng(1)), Some(4));
    assert_eq!(m.take(T0, &ng(1), &[0x77; 16]), Take::Exhausted);
    // spent: more wrong tries do not move the counter
    for _ in 0..10 { assert_eq!(m.take(T0, &ng(1), &[0x78; 16]), Take::Miss); }
    assert_eq!(m.fails(&ng(1)), Some(5));
}

#[test]
fn an_unknown_n_g_makes_no_state() {
    let mut m = mb(8);
    let fixed = m.bytes_in_use();
    for i in 0..200u8 { assert_eq!(m.take(T0, &ng(i), &ad(i)), Take::Miss); }
    assert_eq!(m.len(), 0);
    assert_eq!(m.bytes_in_use(), fixed);
}

#[test]
fn a_full_table_refuses_new_puts_only_and_keeps_what_it_has() {
    let mut m = mb(4);
    for i in 0..4u8 { put(&mut m, T0, i, i, i, b"x").unwrap(); }
    assert_eq!(put(&mut m, T0, 9, 9, 9, b"x"), Err(PutDeny::Full));
    for i in 0..4u8 { assert_eq!(m.take(T0, &ng(i), &ad(i)), Take::Hit(b"x".to_vec())); }
}

#[test]
fn spent_markers_count_against_the_cap_until_their_ticket_ends() {
    let mut m = mb(2);
    put(&mut m, T0, 1, 1, 1, b"x").unwrap();
    put(&mut m, T0, 2, 2, 2, b"x").unwrap();
    assert!(matches!(m.take(T0, &ng(1), &ad(1)), Take::Hit(_)));
    assert!(matches!(m.take(T0, &ng(2), &ad(2)), Take::Hit(_)));
    assert_eq!(m.live_len(), 0);
    assert_eq!(m.len(), 2); // two spent markers still hold the table
    assert_eq!(put(&mut m, T0 + 1, 3, 3, 3, b"x"), Err(PutDeny::Full));
    assert_eq!(put(&mut m, T0 + 120_000, 3, 3, 3, b"x"), Ok(())); // markers ended with their tickets
}

#[test]
fn a_host_may_have_two_live_entries_and_a_taken_one_frees_its_place() {
    let mut m = mb(16);
    put(&mut m, T0, 1, 1, 7, b"x").unwrap();
    put(&mut m, T0, 2, 2, 7, b"x").unwrap();
    assert_eq!(put(&mut m, T0, 3, 3, 7, b"x"), Err(PutDeny::HostCap));
    assert!(matches!(m.take(T0, &ng(1), &ad(1)), Take::Hit(_)));
    assert_eq!(m.host_live(&host(7)), 1);
    put(&mut m, T0, 3, 3, 7, b"x").unwrap();
    // another host is not affected
    put(&mut m, T0, 4, 4, 8, b"x").unwrap();
}

#[test]
fn the_block_shares_hold_at_exactly_their_edge() {
    // /24: 32 live entries; the 33rd from the same block is refused, another block is fine
    let mut m = Mailbox::new(Config::new(4096));
    for i in 0..32u16 { m.put(T0, [(i % 250) as u8, (i / 250) as u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], ad(1), b"x", [i as u8, (i >> 8) as u8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9], T0 + 120_000, 100, 200).unwrap(); }
    assert_eq!(m.put(T0, [200; 16], ad(1), b"x", host(250), T0 + 120_000, 100, 200), Err(PutDeny::Block24Cap));
    m.put(T0, [201; 16], ad(1), b"x", host(251), T0 + 120_000, 101, 201).unwrap();
    // /16 share: floor(5% of 2048) = 102
    assert_eq!(Config::new(2048).per_block16, 102);
    assert_eq!(Config::new(10).per_block16, 1);
    let mut m = Mailbox::new(Config::new(100)); // share = 5
    for i in 0..5u8 { m.put(T0, ng(i), ad(i), b"x", host(i), T0 + 120_000, 300 + i as u64, 7).unwrap(); }
    assert_eq!(m.put(T0, ng(9), ad(9), b"x", host(9), T0 + 120_000, 400, 7), Err(PutDeny::Block16Cap));
}

#[test]
fn the_table_never_grows_and_blob_bytes_return_to_zero() {
    let mut m = mb(2048);
    let fixed = m.bytes_in_use();
    let big = vec![7u8; 1024];
    for i in 0..2048u32 {
        let mut n = [0u8; 16]; n[..4].copy_from_slice(&i.to_be_bytes());
        let mut h = [0u8; 32]; h[..4].copy_from_slice(&(i / 2).to_be_bytes());
        // spread over many /24 and /16 blocks so only the table cap is the limit
        m.put(T0, n, ad(1), &big, h, T0 + 120_000, 1_000 + i as u64, 100_000 + (i / 50) as u64).unwrap();
    }
    assert_eq!(m.len(), 2048);
    assert_eq!(m.bytes_in_use(), fixed + 2048 * blob_alloc(1024), "tables were sized at the start and did not grow");
    // churn: take, expire, put again through many rounds (tombstones must not make a table grow)
    for round in 0..6u32 {
        let now = T0 + 120_000 * (round as u64 + 1);
        m.sweep(now);
        assert_eq!(m.len(), 0);
        for i in 0..2048u32 {
            let mut n = [0u8; 16]; n[..4].copy_from_slice(&(i + 5000 * (round + 1)).to_be_bytes());
            let mut h = [0u8; 32]; h[..4].copy_from_slice(&(i / 2).to_be_bytes());
            m.put(now, n, ad(1), &big, h, now + 120_000, 1_000 + i as u64, 100_000 + (i / 50) as u64).unwrap();
        }
        assert_eq!(m.bytes_in_use(), fixed + 2048 * blob_alloc(1024), "round {round}");
    }
    m.sweep(T0 + 120_000 * 8);
    assert_eq!(m.len(), 0);
    assert_eq!(m.bytes_in_use(), fixed);
}

#[test]
fn a_disabled_mailbox_takes_nothing() {
    let mut m = mb(0);
    assert!(m.disabled());
    assert_eq!(put(&mut m, T0, 1, 1, 1, b"x"), Err(PutDeny::Disabled));
    assert_eq!(m.len(), 0);
}

#[test]
fn a_put_ticket_that_ends_before_the_entry_makes_the_spent_marker_end_with_the_ticket() {
    let mut m = mb(8);
    // ticket ends 30 s after the put: the marker of a taken entry goes at 30 s, not 120 s
    m.put(T0, ng(1), ad(1), b"x", host(1), T0 + 30_000, 1, 1).unwrap();
    assert!(matches!(m.take(T0 + 1, &ng(1), &ad(1)), Take::Hit(_)));
    assert_eq!(m.put(T0 + 29_999, ng(1), ad(1), b"y", host(1), T0 + 29_999 + 1, 1, 1), Err(PutDeny::Replay));
    assert_eq!(m.put(T0 + 30_000, ng(1), ad(1), b"y", host(1), T0 + 30_001, 1, 1), Ok(()));
}

#[test]
fn the_memory_budget_holds_for_every_table_size_around_the_powers_of_two() {
    // spec B.7: tables + every entry holding a 1024-byte blob <= 2.5 KiB x cap + 16 KiB, worst near a power-of-two step
    let blob = vec![1u8; 1024];
    for cap in [1usize, 2, 10, 100, 1000, 1793, 1794, 2048, 2049, 3584, 3585, MAX_ENTRIES_LIMIT] {
        let mut m = mb(cap);
        for i in 0..cap as u32 {
            let mut n = [0u8; 16]; n[..4].copy_from_slice(&i.to_be_bytes());
            let mut h = [0u8; 32]; h[..4].copy_from_slice(&(i / 2).to_be_bytes());
            m.put(T0, n, ad(1), &blob, h, T0 + 120_000, i as u64, 1_000_000 + i as u64).unwrap();
        }
        assert_eq!(m.len(), cap);
        assert!(m.bytes_in_use() <= memory_budget(cap), "cap {cap}: {} > {}", m.bytes_in_use(), memory_budget(cap));
    }
    assert_eq!(memory_budget(2048), 5 * 1024 * 1024 + 16 * 1024, "the default table: 5 MiB + 16 KiB");
}

#[test]
fn a_host_or_block_key_is_gone_when_its_count_is_zero() {
    // zero-count limiter keys must not stay in the tables (spec B.7)
    let mut m = mb(8);
    put(&mut m, T0, 1, 1, 1, b"x").unwrap();
    assert!(matches!(m.take(T0, &ng(1), &ad(1)), Take::Hit(_)));
    assert_eq!(m.host_live(&host(1)), 0);
    assert_eq!(m.key_counts(), (0, 0, 0));
}

#[test]
fn a_put_whose_ticket_is_over_by_the_time_it_holds_the_lock_is_refused_and_changes_nothing() {
    let mut m = mb(8);
    // the ticket ended at T0 + 5 and the request only got the lock at T0 + 5 (or later)
    assert_eq!(m.put(T0 + 5, ng(1), ad(1), b"x", host(1), T0 + 5, 1, 1), Err(PutDeny::TicketEnded));
    assert_eq!(m.put(T0 + 9, ng(1), ad(1), b"x", host(1), T0 + 5, 1, 1), Err(PutDeny::TicketEnded));
    assert_eq!(m.len(), 0);
    // one millisecond of ticket left is enough
    assert_eq!(m.put(T0 + 4, ng(1), ad(1), b"x", host(1), T0 + 5, 1, 1), Ok(()));
}
