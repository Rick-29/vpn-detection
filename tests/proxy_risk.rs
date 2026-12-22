//! Proxy risk from connection clues, and (feature `online`) residential proxies.

#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use common::memory;
use vpn_detection::{Category, ConnectionSignals, ProxyRisk, RiskLevel, RiskReason, VpnDetector};

fn detector() -> VpnDetector {
    let builder = VpnDetector::builder();
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    builder
        .source(memory("v", Category::Vpn, "198.51.100.0/24"))
        .source(memory("d", Category::Datacenter, "47.184.0.0/16"))
        .source(memory("r", Category::Relay, "172.224.226.0/27"))
        .build_local()
        .unwrap()
}

fn risk(ip: &str, signals: ConnectionSignals) -> ProxyRisk {
    detector().check_str(ip).unwrap().proxy_risk(&signals)
}

fn offsets(browser: i32, ip: i32) -> ConnectionSignals {
    ConnectionSignals {
        browser_utc_offset: Some(browser),
        ip_utc_offset: Some(ip),
        ..Default::default()
    }
}

fn rtts(connection: u64, browser: u64) -> ConnectionSignals {
    ConnectionSignals {
        connection_rtt: Some(Duration::from_millis(connection)),
        browser_rtt: Some(Duration::from_millis(browser)),
        ..Default::default()
    }
}

#[test]
fn nothing_suspicious_is_no_risk() {
    let risk = risk("8.8.4.5", ConnectionSignals::default());
    assert_eq!((risk.score, risk.level), (0, RiskLevel::Low));
    assert!(risk.reasons.is_empty());
}

#[test]
fn timezone_must_be_far_off() {
    // Same, next-door, and coast to coast in the USA (IP locations are often that wrong).
    for (browser, ip) in [(60, 60), (60, 120), (-300, -480), (780, -660)] {
        assert_eq!(
            risk("8.8.4.5", offsets(browser, ip)).score,
            0,
            "{browser} {ip}"
        );
    }
    let far = risk("8.8.4.5", offsets(480, -300));
    assert_eq!(far.reasons, [RiskReason::TimezoneMismatch { minutes: 660 }]);
    // Alone it is too weak to act on: roaming phones look the same.
    assert_eq!(far.level, RiskLevel::Low);
    // Browser input can be anything; nonsense is ignored rather than trusted.
    assert_eq!(risk("8.8.4.5", offsets(i32::MIN, 0)).score, 0);
}

#[test]
fn browser_much_slower_than_its_connection() {
    // Jitter, a slow but direct line, and a browser "faster" than its connection.
    for (connection, browser) in [(20, 70), (300, 420), (50, 10), (0, 0)] {
        assert_eq!(
            risk("8.8.4.5", rtts(connection, browser)).score,
            0,
            "{connection} {browser}"
        );
    }
    let slow = risk("8.8.4.5", rtts(20, 220));
    assert_eq!(slow.level, RiskLevel::Medium);
    assert_eq!(
        slow.reasons,
        [RiskReason::SlowerThanConnection {
            gap: Duration::from_millis(200)
        }]
    );
    // A private relay causes exactly this for ordinary users.
    assert_eq!(risk("172.224.226.1", rtts(20, 220)).score, 0);
}

#[test]
fn clues_add_up_but_never_reach_high_alone() {
    let both = ConnectionSignals { ..rtts(20, 220) };
    let both = ConnectionSignals {
        browser_utc_offset: Some(480),
        ip_utc_offset: Some(-300),
        ..both
    };
    let alone = risk("8.8.4.5", both);
    assert_eq!((alone.level, alone.reasons.len()), (RiskLevel::Medium, 2));
    let hosted = risk("47.184.0.1", both);
    assert!(hosted.score > alone.score);
    assert_eq!(hosted.level, RiskLevel::High);
    assert_eq!(
        risk("198.51.100.1", ConnectionSignals::default()).level,
        RiskLevel::High
    );
}

#[cfg(feature = "online")]
mod online {
    use std::sync::{Arc, Mutex};

    use super::*;
    use vpn_detection::{IpKind, ProxyCheckVerifier, Verdict, VerifiedAssessment};

    async fn check(ip: &str, kind: &str, detections: &str, operator: &str) -> VerifiedAssessment {
        let body = format!(
            r#"{{"status":"ok","{ip}":{{"network":{{"provider":"P","type":{kind}}},
            "location":{{"country_code":"JP","timezone":"Asia/Tokyo"}},
            "detections":{{{detections},"tor":false}},"operator":{operator}}}}}"#
        );
        let url = common::serve(Arc::new(Mutex::new((200, body))));
        let verifier = ProxyCheckVerifier::new().unwrap().base_url(url);
        detector()
            .check_online(ip.parse().unwrap(), &verifier)
            .await
            .unwrap()
    }

    const SEEN: &str = r#""proxy":true,"vpn":false,"hosting":false,"compromised":false,"confidence":95,"last_seen":"2026-12-20T18:22:00Z""#;

    #[tokio::test]
    async fn residential_proxies_are_recognised() {
        let none = ConnectionSignals::default();
        for (network, operator) in [
            (r#""Residential""#, "null"),
            (r#""Wireless""#, "null"),
            ("null", r#"{"name":"X","services":["residential_proxies"]}"#),
        ] {
            let result = check("8.8.4.5", network, SEEN, operator).await;
            assert_eq!(result.kind, IpKind::ResidentialProxy, "{network}");
            assert_eq!(result.verdict, Verdict::ProbablyVpn);
            let risk = result.proxy_risk(&none);
            assert_eq!(risk.level, RiskLevel::High);
            assert_eq!(
                risk.reasons,
                [RiskReason::ResidentialProxy {
                    confidence: Some(95)
                }]
            );
            let online = result.online.unwrap();
            assert_eq!(online.last_seen.as_deref(), Some("2026-12-20T18:22:00Z"));
            assert_eq!(online.location.country_code.as_deref(), Some("JP"));
        }
    }

    #[tokio::test]
    async fn other_proxies_and_plain_homes_are_not() {
        let business = check("8.8.4.5", r#""Business""#, SEEN, "null").await;
        assert_eq!(business.kind, IpKind::Proxy);
        let hosted = SEEN.replace(r#""hosting":false"#, r#""hosting":true"#);
        let hosted = check("8.8.4.5", r#""Residential""#, &hosted, "null").await;
        assert_eq!(hosted.kind, IpKind::Proxy);
        // An operator that also sells residential proxies does not make this one.
        let clean = SEEN.replace(r#""proxy":true"#, r#""proxy":false"#);
        let operator = r#"{"services":["residential_proxies"]}"#;
        let clean = check("8.8.4.5", r#""Residential""#, &clean, operator).await;
        assert_eq!(clean.kind, IpKind::Normal);
        assert_eq!(clean.proxy_risk(&ConnectionSignals::default()).score, 0);
    }

    #[tokio::test]
    async fn old_detections_count_less() {
        let doubtful = SEEN.replace("95", "20");
        let result = check("8.8.4.5", r#""Residential""#, &doubtful, "null").await;
        assert_eq!(
            result.proxy_risk(&ConnectionSignals::default()).level,
            RiskLevel::Low
        );
    }

    #[tokio::test]
    async fn the_service_supplies_the_timezone_of_the_address() {
        let clean = SEEN.replace(r#""proxy":true"#, r#""proxy":false"#);
        let result = check("8.8.4.5", r#""Residential""#, &clean, "null").await;
        let browser = |offset| ConnectionSignals {
            browser_utc_offset: Some(offset),
            ..Default::default()
        };
        assert_eq!(result.proxy_risk(&browser(540)).score, 0);
        assert_eq!(
            result.proxy_risk(&browser(0)).reasons,
            [RiskReason::TimezoneMismatch { minutes: 540 }]
        );
    }
}
