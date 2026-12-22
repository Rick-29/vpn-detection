//! `cargo run --features online --example online -- <ip>...`
//! Every address given is sent to proxycheck.io.

use vpn_detection::{ConnectionSignals, ProxyCheckVerifier, VpnDetector};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let detector = VpnDetector::new().await?;
    let mut verifier = ProxyCheckVerifier::new()?;
    if let Ok(key) = std::env::var("PROXYCHECK_KEY") {
        verifier = verifier.api_key(key);
    }
    for argument in std::env::args().skip(1) {
        let result = detector.check_online(argument.parse()?, &verifier).await?;
        println!(
            "{argument}: local {} -> final {}, kind: {}",
            result.local.verdict, result.verdict, result.kind
        );
        println!("    {:?}", result.online);
        // Pass what you measured to find proxies that no service knows.
        println!("    {:?}", result.proxy_risk(&ConnectionSignals::default()));
    }
    Ok(())
}
