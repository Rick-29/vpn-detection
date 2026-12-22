//! `cargo run --features online --example details -- <ip>...`
//! Everything about an address, formatted. Each one is sent to proxycheck.io.

use vpn_detection::{ProxyCheckVerifier, VpnDetector};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let detector = VpnDetector::new().await?;
    let verifier = ProxyCheckVerifier::new()?;
    for argument in std::env::args().skip(1) {
        let details = detector.details(argument.parse()?, &verifier).await?;
        println!("{details}\n");

        // Or pick single values:
        if let Some(online) = &details.online {
            println!(
                "city only: {}\n",
                online.location.city.as_deref().unwrap_or("unknown")
            );
        }
    }
    Ok(())
}
