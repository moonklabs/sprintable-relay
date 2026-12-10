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
    let listen = env("RELAY_LISTEN").unwrap_or_else(|| "127.0.0.1:8080".into());
    let authority = env("RELAY_AUTHORITY").unwrap_or_else(|| die("RELAY_AUTHORITY (e.g. wss://relay.example.org) is required".into()));
    let canonical = relay_proto::normalize_authority(&authority).unwrap_or_else(|e| die(format!("RELAY_AUTHORITY: {e:?}")));
    if canonical != authority { die(format!("RELAY_AUTHORITY must already be in canonical form: {canonical}")); }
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
    let cfg = Config::new(relay_proto::aud_hash(&canonical));
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| die(format!("bind {listen}: {e}")));
    // the address that was really bound (a configured port 0 becomes the port the system chose): tests and scripts read it from here
    let bound = l.local_addr().map_or_else(|_| listen.clone(), |a| a.to_string());
    eprintln!("relay {canonical} listening on {bound} ({})", if acceptor.is_some() { "tls" } else { "plain" });
    tls::serve(relay, l, acceptor, max_conns).await;
}
