//! `cargo run --release --features fast --example batch -- [file]`
//! Classifies every address in a file, or five million random ones.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use vpn_detection::VpnDetector;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let detector = VpnDetector::new().await?;
    let ips: Vec<IpAddr> = match std::env::args().nth(1) {
        Some(file) => std::fs::read_to_string(file)?
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect(),
        None => (0..5_000_000u32)
            .map(|i| Ipv4Addr::from(i.wrapping_mul(2_654_435_761)).into())
            .collect(),
    };

    let start = Instant::now();
    let kinds = detector.kinds(&ips);
    let time = start.elapsed();

    let mut counts = BTreeMap::new();
    for kind in kinds {
        *counts.entry(kind.to_string()).or_insert(0u32) += 1;
    }
    for (kind, count) in counts {
        println!("{count:>10}  {kind}");
    }
    let threads = if cfg!(feature = "fast") {
        "all cores"
    } else {
        "one core"
    };
    let each = time.as_nanos() as f64 / ips.len().max(1) as f64;
    println!(
        "{} addresses in {time:.1?} on {threads}, {each:.1} ns each",
        ips.len()
    );
    Ok(())
}
