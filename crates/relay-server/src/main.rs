use relay_server::{tls, Config, Relay};

fn die(msg: String) -> ! { eprintln!("{msg}"); std::process::exit(2) }

/// An unset or empty variable is `None`; a variable that is set but not valid UTF-8 stops the start (it must not be
/// mistaken for "unset", which could silently turn TLS off).
fn env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => die(format!("{name} is not valid UTF-8")),
    }
}

#[tokio::main]
async fn main() {
    // the names of before story 5250: a setting under one of them would be ignored without a word, so the start is refused (even when it is empty)
    for (old, new) in [("RELAY_LISTEN", "RELAY_LISTEN_ADDR"), ("RELAY_AUTHORITY", "RELAY_PUBLIC_AUTHORITY")] {
        if std::env::var_os(old).is_some() { die(format!("{old} is not read any more: rename it to {new}")); }
    }
    let listen = env("RELAY_LISTEN_ADDR").unwrap_or_else(|| "127.0.0.1:8080".into());
    let authority = env("RELAY_PUBLIC_AUTHORITY").unwrap_or_else(|| die("RELAY_PUBLIC_AUTHORITY (e.g. wss://relay.example.org) is required".into()));
    let canonical = relay_proto::normalize_authority(&authority).unwrap_or_else(|e| die(format!("RELAY_PUBLIC_AUTHORITY: {e:?}")));
    if canonical != authority { die(format!("RELAY_PUBLIC_AUTHORITY must already be in canonical form: {canonical}")); }
    let max_conns: usize = match env("RELAY_MAX_CONNS") { None => 20_000, Some(v) => v.parse().ok().filter(|n| (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(n)).unwrap_or_else(|| die(format!("RELAY_MAX_CONNS must be a number from 1 to {}", tokio::sync::Semaphore::MAX_PERMITS))) };
    let acceptor = match (env("RELAY_TLS_CERT"), env("RELAY_TLS_KEY")) {
        (Some(c), Some(k)) => {
            let cert = std::fs::read(&c).unwrap_or_else(|e| die(format!("RELAY_TLS_CERT: {e}")));
            let key = std::fs::read(&k).unwrap_or_else(|e| die(format!("RELAY_TLS_KEY: {e}")));
            Some(tls::acceptor_from_pem(&cert, &key).unwrap_or_else(|e| die(format!("TLS: {e}"))))
        }
        (None, None) => None,
        _ => die("RELAY_TLS_CERT and RELAY_TLS_KEY must be set together".into()),
    };
    let mut cfg = Config::new(relay_proto::aud_hash(&canonical));
    // what is exposed and what a registering host must prove (spec section 7): a refusal here is a refusal to start, before any socket is bound
    let ops = relay_server::settings::parse_ops(&env, &listen, acceptor.is_some()).unwrap_or_else(|e| die(e));
    cfg.pow_bits = ops.pow_bits;
    if let Some(n) = ops.max_hosts { cfg.max_hosts = n; }
    // mailbox table size (spec §1.9): 0 turns the mailbox off, more than 65536 is a mistake
    if let Some(v) = env("RELAY_MAILBOX_MAX_ENTRIES") {
        cfg.mailbox_max_entries = v.parse().ok().filter(|n| *n <= relay_core::mailbox::MAX_ENTRIES_LIMIT).unwrap_or_else(|| die("RELAY_MAILBOX_MAX_ENTRIES must be a number from 0 to 8192".into()));
    }
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let admin = tokio::net::TcpListener::bind(ops.admin_addr).await.unwrap_or_else(|e| die(format!("bind {}: {e}", ops.admin_addr)));
    let l = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| die(format!("bind {listen}: {e}")));
    // the address that was really bound (a configured port 0 becomes the port the system chose): tests and scripts read it from here
    let bound = l.local_addr().map_or_else(|_| listen.clone(), |a| a.to_string());
    eprintln!("relay {canonical} listening on {bound} ({})", if acceptor.is_some() { "tls" } else { "plain" });
    eprintln!("admin (/health /ready /metrics) listening on {} ({}); registration proof of work {} bits{}", admin.local_addr().map_or_else(|_| ops.admin_addr.to_string(), |a| a.to_string()),
        if ops.admin_token.is_some() { "token required" } else { "loopback, no token" }, ops.pow_bits, if ops.public { "; public start conditions checked" } else { "" });
    tokio::spawn(relay_server::admin::serve_admin(relay.clone(), admin, ops.admin_token.clone()));
    tls::serve(relay, l, acceptor, max_conns).await;
}
