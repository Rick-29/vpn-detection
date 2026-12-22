//! `cargo run --release --features fast --example firewall`
//! Then open http://127.0.0.1:8080, or try an address: http://127.0.0.1:8080/47.184.236.91
//!
//! Decides how closely to check each connection, using only local lists.

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vpn_detection::{IpKind, VpnDetector};

const UPDATE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Scrutiny {
    /// The usual rate limits. Attackers use home connections too, so never skip those.
    Normal,
    Elevated,
    High,
}

fn scrutiny(detector: &VpnDetector, ip: IpAddr) -> Scrutiny {
    match detector.kind(ip) {
        IpKind::Vpn | IpKind::Tor | IpKind::Proxy => Scrutiny::High,
        IpKind::Normal | IpKind::PrivateRelay | IpKind::Dns => Scrutiny::Normal,
        // Servers, and addresses that the lists say nothing about.
        _ => Scrutiny::Elevated,
    }
}

async fn keep_updated(detector: VpnDetector) {
    loop {
        tokio::time::sleep(UPDATE_EVERY).await;
        match detector.update_databases().await {
            Ok(report) => println!(
                "lists: {} updated, {} failed",
                report.updated.len(),
                report.failed.len()
            ),
            // The old lists stay in use.
            Err(error) => eprintln!("lists not updated: {error}"),
        }
    }
}

async fn serve(detector: VpnDetector, mut stream: TcpStream, peer: IpAddr) -> std::io::Result<()> {
    // Behind your own proxy, take the address from the header that it sets instead.
    let mut request = [0; 1024];
    let length = stream.read(&mut request).await?;
    let request = String::from_utf8_lossy(request.get(..length).unwrap_or_default()).into_owned();
    // Only for trying things out: a real server must not let visitors choose their address.
    let path = request.split(' ').nth(1).unwrap_or_default();
    let ip = path.trim_start_matches('/').parse().unwrap_or(peer);

    let level = scrutiny(&detector, ip);
    if level != Scrutiny::Normal
        && let Ok(result) = detector.check(ip)
    {
        println!("{ip}: {level:?}, {}, {:?}", result.verdict, result.evidence);
    }
    let body = format!("{ip}: {level:?}\n");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all((head + &body).as_bytes()).await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let detector = VpnDetector::new().await?;
    tokio::spawn(keep_updated(detector.clone()));

    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    println!("listening on http://{}", listener.local_addr()?);
    loop {
        let (stream, peer) = listener.accept().await?;
        let detector = detector.clone();
        tokio::spawn(async move {
            // A slow visitor must not hold a connection forever.
            let work = serve(detector, stream, peer.ip());
            let _ = tokio::time::timeout(Duration::from_secs(5), work).await;
        });
    }
}
