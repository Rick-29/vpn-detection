//! `cargo run --example check -- <ip>...`
//! Set `VPN_DETECTION_UPDATE=1` to refresh the databases first.

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let detector = vpn_detection::VpnDetector::new().await?;
    if std::env::var_os("VPN_DETECTION_UPDATE").is_some() {
        let report = detector.update_databases().await?;
        println!(
            "updated {}, unchanged {}, failed {}",
            report.updated.len(),
            report.unchanged.len(),
            report.failed.len()
        );
    }
    for argument in std::env::args().skip(1) {
        let info: vpn_detection::IpInfo = argument.parse()?;
        println!("{argument}: {}, {}", info.format, info.scope);
        let result = detector.check_str(&argument)?;
        println!(
            "{} -> {}, kind: {} (score {})",
            result.ip, result.verdict, result.kind, result.score
        );
        for evidence in &result.evidence {
            let nearby = if evidence.nearby { " (nearby)" } else { "" };
            println!("    {} {}{nearby}", evidence.database, evidence.network);
        }
    }
    Ok(())
}
