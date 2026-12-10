//! Pre-authentication socket budgets (spec §2): per-kind global budgets that never lend to each other, per-IP, per-/24
//! (IPv6 /48) and per-/16 (IPv6 /32) caps. Newcomers beyond a cap are refused (the caller answers 404 before the
//! upgrade); sockets already in are never evicted. Pure counters: the caller holds one lock.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind { C2 = 0, A2 = 1, HostDoor = 2 }

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub budget: [usize; 3],
    pub per_ip: usize,
    pub per_block24: usize,
    /// share of one kind's budget a /16 may hold, in percent (spec: 5 %)
    pub block16_share_pct: usize,
}
impl Default for Limits {
    fn default() -> Self { Limits { budget: [256, 192, 64], per_ip: 8, per_block24: 64, block16_share_pct: 5 } }
}
impl Limits {
    /// /16 cap for a kind: ceil(share × budget), at least 1.
    pub fn block16_cap(&self, k: Kind) -> usize { ((self.budget[k as usize] * self.block16_share_pct + 99) / 100).max(1) }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Key([u8; 17]);
fn key(tag: u8, ip: IpAddr, bytes: usize) -> Key {
    let mut k = [0u8; 17];
    k[0] = tag;
    match ip {
        IpAddr::V4(a) => { k[1] = 4; let o = a.octets(); let n = bytes.min(4); k[2..2 + n].copy_from_slice(&o[..n]); }
        IpAddr::V6(a) => { k[1] = 6; let o = a.octets(); let n = bytes.min(16); k[2..2 + n].copy_from_slice(&o[..n]); }
    }
    Key(k)
}

/// What `enter` returns; hand it back to `leave` exactly once.
#[derive(Clone, Copy, Debug)]
pub struct Ticket { kind: Kind, ip: Key, b24: Key, b16: Key }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Denied { KindFull, IpFull, Block24Full, Block16Full }

pub struct Preauth {
    lim: Limits,
    used: [usize; 3],
    ip: HashMap<Key, usize>,
    b24: HashMap<Key, usize>,
    b16: HashMap<(Kind, Key), usize>,
}

impl Preauth {
    pub fn new(lim: Limits) -> Self { Preauth { lim, used: [0; 3], ip: HashMap::new(), b24: HashMap::new(), b16: HashMap::new() } }
    pub fn used(&self, k: Kind) -> usize { self.used[k as usize] }

    pub fn enter(&mut self, kind: Kind, ip: IpAddr) -> Result<Ticket, Denied> {
        // per-IP bucket: exact IPv4 address, /64 for IPv6; blocks: /24 + /16 (IPv4), /48 + /32 (IPv6)
        let (ip_bytes, b24_bytes, b16_bytes) = match ip { IpAddr::V4(_) => (4, 3, 2), IpAddr::V6(_) => (8, 6, 4) };
        let t = Ticket { kind, ip: key(1, ip, ip_bytes), b24: key(2, ip, b24_bytes), b16: key(3, ip, b16_bytes) };
        if self.used[kind as usize] >= self.lim.budget[kind as usize] { return Err(Denied::KindFull); }
        if self.b24.get(&t.b24).copied().unwrap_or(0) >= self.lim.per_block24 { return Err(Denied::Block24Full); }
        if self.b16.get(&(kind, t.b16)).copied().unwrap_or(0) >= self.lim.block16_cap(kind) { return Err(Denied::Block16Full); }
        if self.ip.get(&t.ip).copied().unwrap_or(0) >= self.lim.per_ip { return Err(Denied::IpFull); }
        self.used[kind as usize] += 1;
        *self.ip.entry(t.ip).or_insert(0) += 1;
        *self.b24.entry(t.b24).or_insert(0) += 1;
        *self.b16.entry((kind, t.b16)).or_insert(0) += 1;
        Ok(t)
    }

    pub fn leave(&mut self, t: Ticket) {
        self.used[t.kind as usize] = self.used[t.kind as usize].saturating_sub(1);
        dec(&mut self.ip, t.ip); dec(&mut self.b24, t.b24); dec(&mut self.b16, (t.kind, t.b16));
    }
}
fn dec<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: K) {
    if let Some(v) = m.get_mut(&k) { *v -= 1; if *v == 0 { m.remove(&k); } }
}
