//! The operator settings that decide what the relay exposes and what it asks of a registering host (spec §7). Pure: it reads variables
//! through a lookup function and returns a value or one sentence naming the variable at fault, so every start refusal is a unit test.
//!
//! Closed by default: the admin address is loopback, a non-loopback admin address needs a token, `RELAY_PUBLIC=1` refuses to start
//! unless the registration proof of work is set (0 is not "unset-and-fine" for a public relay), the admin token is set and the
//! listener is either TLS in this process or loopback.

use std::net::SocketAddr;

pub const DEFAULT_ADMIN_ADDR: &str = "127.0.0.1:9090";
/// the defined range of `pow_bits` (spec §1.2: 0..=40)
pub const MAX_POW_BITS: u8 = 40;
/// registered hosts the table may be asked to hold (each costs about 20 KB of memory: see README)
pub const MAX_HOSTS_LIMIT: usize = 1_000_000;
pub const MIN_TOKEN_LEN: usize = 16;
pub const MAX_TOKEN_LEN: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub struct Ops {
    pub admin_addr: SocketAddr,
    pub admin_token: Option<String>,
    pub pow_bits: u8,
    /// `None` = not set (the library default applies); a public relay must set it
    pub max_hosts: Option<usize>,
    pub public: bool,
}

fn is_loopback(addr: &str) -> bool { addr.parse::<SocketAddr>().map_or(false, |a| a.ip().is_loopback()) }

/// `listen` = the public listener as configured, `tls` = whether this process terminates TLS on it.
pub fn parse_ops(get: &dyn Fn(&str) -> Option<String>, listen: &str, tls: bool) -> Result<Ops, String> {
    let pow_set = get("RELAY_REGISTER_POW_BITS");
    let pow_bits = match &pow_set {
        None => 0,
        Some(v) => v.parse::<u8>().ok().filter(|n| *n <= MAX_POW_BITS).ok_or_else(|| format!("RELAY_REGISTER_POW_BITS must be a number from 0 to {MAX_POW_BITS}"))?,
    };
    let max_hosts = match get("RELAY_MAX_HOSTS") {
        None => None,
        Some(v) => Some(v.parse::<usize>().ok().filter(|n| (1..=MAX_HOSTS_LIMIT).contains(n)).ok_or_else(|| format!("RELAY_MAX_HOSTS must be a number from 1 to {MAX_HOSTS_LIMIT}"))?),
    };
    let admin_raw = get("RELAY_ADMIN_ADDR").unwrap_or_else(|| DEFAULT_ADMIN_ADDR.into());
    let admin_addr: SocketAddr = admin_raw.parse().map_err(|_| "RELAY_ADMIN_ADDR must be an IP address and a port, e.g. 127.0.0.1:9090".to_string())?;
    if let Ok(l) = listen.parse::<SocketAddr>() {
        if l.port() != 0 && l.port() == admin_addr.port() && (l.ip() == admin_addr.ip() || l.ip().is_unspecified() || admin_addr.ip().is_unspecified()) {
            return Err("RELAY_ADMIN_ADDR must not be the same address as RELAY_LISTEN_ADDR: /ready and /metrics are not served on the public listener".into());
        }
    }
    let admin_token = match get("RELAY_ADMIN_TOKEN") {
        None => None,
        Some(t) => {
            if t.len() < MIN_TOKEN_LEN || t.len() > MAX_TOKEN_LEN || !t.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("RELAY_ADMIN_TOKEN must be {MIN_TOKEN_LEN} to {MAX_TOKEN_LEN} printable characters without spaces (its value is not shown)"));
            }
            Some(t)
        }
    };
    if !admin_addr.ip().is_loopback() && admin_token.is_none() {
        return Err("RELAY_ADMIN_ADDR is not a loopback address: RELAY_ADMIN_TOKEN is required (otherwise /ready and /metrics would be open to whoever can reach it)".into());
    }
    let public = match get("RELAY_PUBLIC").as_deref() {
        Some("0") => false,
        Some("1") => true,
        // not said: a loopback listener is development; anything else must say which it is (so a bare `RELAY_LISTEN_ADDR=0.0.0.0:…` never starts as a public relay without the public checks)
        None if is_loopback(listen) => false,
        None => return Err("RELAY_LISTEN_ADDR is not a loopback address and RELAY_PUBLIC is not set: set RELAY_PUBLIC=1 (the public checks) or RELAY_PUBLIC=0 (a private network or development)".into()),
        Some(_) => return Err("RELAY_PUBLIC must be 0 or 1".into()),
    };
    if public {
        if pow_bits == 0 { return Err("RELAY_PUBLIC=1 needs RELAY_REGISTER_POW_BITS from 1 to 40 (a public relay does not start with no registration proof of work)".into()); }
        if admin_token.is_none() { return Err("RELAY_PUBLIC=1 needs RELAY_ADMIN_TOKEN".into()); }
        if max_hosts.is_none() { return Err("RELAY_PUBLIC=1 needs RELAY_MAX_HOSTS (a number the memory of this machine can hold: about 20 KB per host)".into()); }
        if !tls && !is_loopback(listen) { return Err("RELAY_PUBLIC=1 needs TLS in this process (RELAY_TLS_CERT and RELAY_TLS_KEY) unless RELAY_LISTEN_ADDR is a loopback address".into()); }
    }
    Ok(Ops { admin_addr, admin_token, pow_bits, max_hosts, public })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    fn ops(pairs: &[(&str, &str)], listen: &str, tls: bool) -> Result<Ops, String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        parse_ops(&|k| m.get(k).cloned(), listen, tls)
    }
    const TOK: &str = "0123456789abcdef0123";

    #[test]
    fn the_defaults_are_closed() {
        let o = ops(&[], "127.0.0.1:8080", false).unwrap();
        assert_eq!(o.admin_addr, "127.0.0.1:9090".parse().unwrap()); assert!(o.admin_token.is_none()); assert_eq!(o.pow_bits, 0); assert!(!o.public);
    }
    #[test]
    fn a_non_loopback_admin_address_needs_a_token_and_a_good_token_is_taken() {
        for a in ["0.0.0.0:9090", "10.0.0.5:9090", "[::]:9090", "[2001:db8::1]:9090"] {
            let e = ops(&[("RELAY_ADMIN_ADDR", a)], "127.0.0.1:8080", false).unwrap_err(); assert!(e.contains("RELAY_ADMIN_TOKEN"), "{a}: {e}");
            assert!(ops(&[("RELAY_ADMIN_ADDR", a), ("RELAY_ADMIN_TOKEN", TOK)], "127.0.0.1:8080", false).is_ok(), "{a}");
        }
        for a in ["127.0.0.1:9090", "[::1]:9090"] { assert!(ops(&[("RELAY_ADMIN_ADDR", a)], "127.0.0.1:8080", false).is_ok(), "{a}"); }
    }
    #[test]
    fn a_bad_admin_address_or_token_is_refused_and_the_token_is_not_echoed() {
        assert!(ops(&[("RELAY_ADMIN_ADDR", "localhost:9090")], "127.0.0.1:8080", false).is_err());
        assert!(ops(&[("RELAY_ADMIN_ADDR", "9090")], "127.0.0.1:8080", false).is_err());
        for t in ["short", "has a space in it 123456", "tab\there1234567890", &"x".repeat(MAX_TOKEN_LEN + 1)] {
            let e = ops(&[("RELAY_ADMIN_TOKEN", t)], "127.0.0.1:8080", false).unwrap_err();
            assert!(e.contains("RELAY_ADMIN_TOKEN") && !e.contains(t), "{e}");
        }
    }
    #[test]
    fn the_admin_address_is_never_the_public_listener() {
        for (listen, admin) in [("0.0.0.0:9090", "127.0.0.1:9090"), ("127.0.0.1:9090", "127.0.0.1:9090"), ("127.0.0.1:9090", "0.0.0.0:9090")] {
            let e = ops(&[("RELAY_ADMIN_ADDR", admin), ("RELAY_ADMIN_TOKEN", TOK)], listen, false).unwrap_err(); assert!(e.contains("RELAY_ADMIN_ADDR"), "{listen} {admin}: {e}");
        }
        assert!(ops(&[("RELAY_ADMIN_ADDR", "127.0.0.1:9091"), ("RELAY_PUBLIC", "0")], "0.0.0.0:9090", false).is_ok());
    }
    #[test]
    fn the_proof_of_work_bits_are_a_number_in_the_defined_range() {
        for v in ["0", "1", "20", "40"] { assert_eq!(ops(&[("RELAY_REGISTER_POW_BITS", v)], "127.0.0.1:8080", false).unwrap().pow_bits, v.parse::<u8>().unwrap()); }
        for v in ["41", "256", "-1", "many", ""] { assert!(ops(&[("RELAY_REGISTER_POW_BITS", v)], "127.0.0.1:8080", false).unwrap_err().contains("RELAY_REGISTER_POW_BITS"), "{v}"); }
    }
    #[test]
    fn the_host_cap_is_a_number_in_range() {
        assert_eq!(ops(&[("RELAY_MAX_HOSTS", "5000")], "127.0.0.1:8080", false).unwrap().max_hosts, Some(5000));
        assert_eq!(ops(&[], "127.0.0.1:8080", false).unwrap().max_hosts, None);
        for v in ["0", "1000001", "-1", "many", ""] { assert!(ops(&[("RELAY_MAX_HOSTS", v)], "127.0.0.1:8080", false).unwrap_err().contains("RELAY_MAX_HOSTS"), "{v}"); }
    }
    #[test]
    fn a_public_relay_refuses_to_start_without_any_one_of_its_conditions() {
        let good = [("RELAY_PUBLIC", "1"), ("RELAY_REGISTER_POW_BITS", "12"), ("RELAY_ADMIN_TOKEN", TOK), ("RELAY_MAX_HOSTS", "4000")];
        assert!(ops(&good, "0.0.0.0:8443", true).unwrap().public);
        for skip in ["RELAY_REGISTER_POW_BITS", "RELAY_ADMIN_TOKEN", "RELAY_MAX_HOSTS"] {
            let some: Vec<_> = good.iter().copied().filter(|(k, _)| *k != skip).collect();
            assert!(ops(&some, "0.0.0.0:8443", true).unwrap_err().contains(skip), "without {skip}");
        }
        assert!(ops(&[("RELAY_PUBLIC", "1"), ("RELAY_REGISTER_POW_BITS", "0"), ("RELAY_ADMIN_TOKEN", TOK), ("RELAY_MAX_HOSTS", "4000")], "0.0.0.0:8443", true).is_err(), "0 bits is not a public setting");
        assert!(ops(&good, "0.0.0.0:8443", false).unwrap_err().contains("TLS"), "plain listener on a non-loopback address");
        assert!(ops(&good, "relay.example:8443", false).is_err(), "an address that is not an IP is not taken for loopback");
        assert!(ops(&good, "127.0.0.1:8443", false).is_ok(), "plain on loopback (development)");
        assert!(ops(&[("RELAY_PUBLIC", "true")], "127.0.0.1:8443", false).unwrap_err().contains("RELAY_PUBLIC"));
        // RELAY_PUBLIC=0 says "private network / development": none of this is asked (self-hosting keeps working with no proof of work)
        assert!(!ops(&[("RELAY_PUBLIC", "0")], "0.0.0.0:8080", false).unwrap().public);
        // not said on a loopback listener = development; not said on any other address = refused, whatever else is set
        assert!(!ops(&[], "127.0.0.1:8080", false).unwrap().public);
        assert!(ops(&[], "0.0.0.0:8080", false).unwrap_err().contains("RELAY_PUBLIC"));
        assert!(ops(&[], "[::]:8080", true).unwrap_err().contains("RELAY_PUBLIC"));
        assert!(ops(&[("RELAY_REGISTER_POW_BITS", "12"), ("RELAY_ADMIN_TOKEN", TOK), ("RELAY_MAX_HOSTS", "4000")], "0.0.0.0:8443", true).is_err(), "every other setting does not stand in for the answer");
    }
}
