//! The two reference addresses: one is used as a VPN, one is a normal user.

#![allow(clippy::unwrap_used)]

mod common;

use common::memory;
use vpn_detection::{Category, IpKind, Verdict, VpnDetector};

const HOSTED_VPN: &str = "72.62.239.250";
const NORMAL_USER: &str = "2803:9810:3de1:bb10:c0ee:4dd5:5c3d:d72";

fn assert_examples(detector: &VpnDetector) {
    let vpn = detector.check_str(HOSTED_VPN).unwrap();
    dbg!(&vpn);
    assert!(detector.is_vpn(vpn.ip) && detector.is_datacenter(vpn.ip));
    assert!(!detector.is_user(vpn.ip) && !detector.is_dns(vpn.ip));
    assert_eq!(vpn.kind, IpKind::Datacenter);
    assert_eq!(vpn.verdict, Verdict::ProbablyVpn);

    let normal = detector.check_str(NORMAL_USER).unwrap();
    dbg!(&normal);
    assert!(detector.is_user(normal.ip));
    assert!(!detector.is_vpn(normal.ip) && !detector.is_dns(normal.ip));
    assert_eq!(normal.kind, IpKind::Normal);
    assert_eq!(normal.verdict, Verdict::MostLikelyNotVpn);
    assert!(normal.evidence.is_empty());
}

/// Pinned excerpt of the public lists, so it runs offline and never drifts.
#[test]
fn reference_addresses() {
    let builder = VpnDetector::builder()
        .source(memory("vpn", Category::Vpn, "23.144.160.67\n2001:ac8::/32"))
        .source(memory(
            "datacenter",
            Category::Datacenter,
            "72.62.0.0/16\n2001:470::/32",
        ));
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    assert_examples(&builder.build_local().unwrap());
}

/// `cargo test --test example_ips -- --ignored` (downloads the real lists).
#[cfg(feature = "remote")]
#[tokio::test]
#[ignore = "needs network access; upstream lists change"]
async fn reference_addresses_against_live_lists() {
    let dir = tempfile::tempdir().unwrap();
    let detector = VpnDetector::builder()
        .data_dir(dir.path())
        .strict()
        .build()
        .await
        .unwrap();
    assert_examples(&detector);
}
