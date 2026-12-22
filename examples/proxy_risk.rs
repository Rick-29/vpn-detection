//! `cargo run --example proxy_risk`
//! Decides whether to show a captcha, from the address and clues about the connection.

use std::time::Duration;

use vpn_detection::{
    Category, ConnectionSignals, DatabaseInfo, Dataset, RiskLevel, Source, VpnDetector,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let info = DatabaseInfo::new("servers", Category::Datacenter)?;
    let builder =
        VpnDetector::builder().source(Source::Memory(Dataset::parse(info, "192.0.2.0/24")?));
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    let detector = builder.build_local()?;

    let ordinary = ConnectionSignals {
        browser_utc_offset: Some(60), // -new Date().getTimezoneOffset()
        ip_utc_offset: Some(60),      // from GeoIP data, or automatic with `check_online`
        connection_rtt: Some(Duration::from_millis(20)),
        browser_rtt: Some(Duration::from_millis(35)),
    };
    // Clock from Asia, and the browser answers long after the connection does.
    let suspicious = ConnectionSignals {
        browser_utc_offset: Some(480),
        browser_rtt: Some(Duration::from_millis(260)),
        ..ordinary
    };

    for (visitor, ip, signals) in [
        ("home user", "203.0.113.5", ordinary),
        ("home address, odd clues", "203.0.113.5", suspicious),
        ("server", "192.0.2.10", ordinary),
        ("server, odd clues", "192.0.2.10", suspicious),
    ] {
        let risk = detector.check_str(ip)?.proxy_risk(&signals);
        let action = match risk.level {
            RiskLevel::Low => "let in",
            RiskLevel::Medium => "captcha",
            RiskLevel::High => "captcha and second factor",
        };
        println!(
            "{visitor}: score {}, {action}\n    {:?}",
            risk.score, risk.reasons
        );
    }
    Ok(())
}
