use relay_server::{tls, Config, Relay};

fn env(name: &str) -> Option<String> { std::env::var(name).ok().filter(|v| !v.is_empty()) }
fn die(msg: String) -> ! { eprintln!("{msg}"); std::process::exit(2) }

#[tokio::main]
async fn main() {
    let listen = env("RELAY_LISTEN").unwrap_or_else(|| "127.0.0.1:8080".into());
    let authority = env("RELAY_AUTHORITY").unwrap_or_else(|| die("RELAY_AUTHORITY (e.g. wss://relay.example.org) is required".into()));
    let canonical = relay_proto::normalize_authority(&authority).unwrap_or_else(|e| die(format!("RELAY_AUTHORITY: {e:?}")));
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
    eprintln!("relay {canonical} listening on {listen} ({})", if acceptor.is_some() { "tls" } else { "plain" });
    tls::serve(relay, l, acceptor).await;
}
