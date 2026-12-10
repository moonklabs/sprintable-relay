use relay_core::preauth::*;
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr { s.parse().unwrap() }
fn small() -> Limits { Limits { budget: [20, 20, 20], per_ip: 3, per_block24: 5, block16_share_pct: 50 } }

#[test]
fn defaults_match_the_spec_table() {
    let l = Limits::default();
    assert_eq!(l.budget, [256, 192, 64]);
    assert_eq!((l.per_ip, l.per_block24), (8, 64));
    assert_eq!((l.block16_cap(Kind::C2), l.block16_cap(Kind::A2), l.block16_cap(Kind::HostDoor)), (13, 10, 4), "5 % of each budget, rounded up");
}

#[test]
fn per_ip_cap_refuses_only_the_newcomer() {
    let mut p = Preauth::new(small());
    let t: Vec<_> = (0..3).map(|_| p.enter(Kind::A2, ip("10.1.1.1")).unwrap()).collect();
    assert_eq!(p.enter(Kind::A2, ip("10.1.1.1")).unwrap_err(), Denied::IpFull);
    assert!(p.enter(Kind::A2, ip("10.1.1.2")).is_ok(), "another address in the same block still gets in");
    p.leave(t[0]);
    assert!(p.enter(Kind::A2, ip("10.1.1.1")).is_ok(), "a slot came back when a socket left");
}

#[test]
fn ip_cap_counts_all_kinds_together() {
    let mut p = Preauth::new(small());
    p.enter(Kind::C2, ip("10.1.1.1")).unwrap(); p.enter(Kind::A2, ip("10.1.1.1")).unwrap(); p.enter(Kind::HostDoor, ip("10.1.1.1")).unwrap();
    assert_eq!(p.enter(Kind::C2, ip("10.1.1.1")).unwrap_err(), Denied::IpFull);
}

#[test]
fn kind_budgets_do_not_lend() {
    let mut p = Preauth::new(Limits { budget: [2, 50, 50], per_ip: 50, per_block24: 500, block16_share_pct: 100 });
    p.enter(Kind::C2, ip("10.0.0.1")).unwrap(); p.enter(Kind::C2, ip("10.0.1.1")).unwrap();
    assert_eq!(p.enter(Kind::C2, ip("10.0.2.1")).unwrap_err(), Denied::KindFull);
    assert!(p.enter(Kind::A2, ip("10.0.2.1")).is_ok(), "A2 budget is its own");
    assert_eq!(p.used(Kind::C2), 2);
}

#[test]
fn block24_cap_counts_all_kinds_and_ipv6_uses_slash48() {
    let mut p = Preauth::new(Limits { budget: [100, 100, 100], per_ip: 100, per_block24: 4, block16_share_pct: 100 });
    for i in 0..4 { p.enter(Kind::A2, ip(&format!("10.2.3.{i}"))).unwrap(); }
    assert_eq!(p.enter(Kind::C2, ip("10.2.3.99")).unwrap_err(), Denied::Block24Full);
    assert!(p.enter(Kind::A2, ip("10.2.4.1")).is_ok());
    for i in 0..4 { p.enter(Kind::A2, ip(&format!("2001:db8:1:{i}::1"))).unwrap(); }
    assert_eq!(p.enter(Kind::A2, ip("2001:db8:1:ffff::1")).unwrap_err(), Denied::Block24Full, "same /48");
    assert!(p.enter(Kind::A2, ip("2001:db8:2::1")).is_ok());
}

#[test]
fn ipv6_per_ip_bucket_is_a_slash64() {
    let mut p = Preauth::new(small());
    for i in 0..3 { p.enter(Kind::A2, ip(&format!("2001:db8:1:1::{}", i + 1))).unwrap(); }
    assert_eq!(p.enter(Kind::A2, ip("2001:db8:1:1:dead::1")).unwrap_err(), Denied::IpFull);
    assert!(p.enter(Kind::A2, ip("2001:db8:1:2::1")).is_ok());
}

#[test]
fn block16_share_is_per_kind_and_leaves_other_blocks_alone() {
    let mut p = Preauth::new(Limits { budget: [100, 100, 100], per_ip: 100, per_block24: 100, block16_share_pct: 5 });
    for i in 0..5 { p.enter(Kind::C2, ip(&format!("10.7.{i}.1"))).unwrap(); }
    assert_eq!(p.enter(Kind::C2, ip("10.7.9.1")).unwrap_err(), Denied::Block16Full);
    assert!(p.enter(Kind::A2, ip("10.7.9.1")).is_ok(), "the share is per kind");
    assert!(p.enter(Kind::C2, ip("10.8.0.1")).is_ok(), "another /16 is untouched");
    // IPv6: /32
    for i in 0..5 { p.enter(Kind::C2, ip(&format!("2001:db8:{i}::1"))).unwrap(); }
    assert_eq!(p.enter(Kind::C2, ip("2001:db8:ff::1")).unwrap_err(), Denied::Block16Full);
    assert!(p.enter(Kind::C2, ip("2001:db9::1")).is_ok());
}

#[test]
fn leaving_returns_every_counter_and_empties_the_tables() {
    let mut p = Preauth::new(small());
    let t = p.enter(Kind::A2, ip("10.1.1.1")).unwrap();
    p.leave(t);
    assert_eq!(p.used(Kind::A2), 0);
    for _ in 0..3 { p.enter(Kind::A2, ip("10.1.1.1")).unwrap(); }
}

#[test]
fn one_kinds_sockets_never_use_up_another_kinds_block_share() {
    let mut p = Preauth::new(Limits { budget: [100, 100, 100], per_ip: 100, per_block24: 100, block16_share_pct: 5 });
    for i in 0..5 { p.enter(Kind::A2, ip(&format!("10.9.{i}.1"))).unwrap(); }
    for i in 0..5 { p.enter(Kind::C2, ip(&format!("10.9.{}.1", i + 10))).unwrap_or_else(|e| panic!("C2 {i}: {e:?}")); }
}
