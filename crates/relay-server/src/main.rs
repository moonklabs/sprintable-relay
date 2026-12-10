use relay_server::{Config, Relay};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let listen = std::env::var("RELAY_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let authority = std::env::var("RELAY_AUTHORITY").unwrap_or_else(|_| "wss://localhost".into());
    let cfg = Config::new(relay_proto::aud_hash(&authority));
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay: Arc<Relay> = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind(&listen).await.expect("bind");
    eprintln!("relay listening on {listen}");
    loop {
        let Ok((s, peer)) = l.accept().await else { continue };
        let r = relay.clone();
        tokio::spawn(async move { r.handle(Box::new(s), peer.ip()).await });
    }
}
