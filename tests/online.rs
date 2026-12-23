#![cfg(feature = "online")]
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{memory, serve};
use vpn_detection::{
    Category, IpKind, OnlineError, ProxyCheckVerifier, Verdict, VpnDetectionVerifier, VpnDetector,
};

fn body(ip: &str, vpn: bool, hosting: bool) -> String {
    format!(
        r#"{{"status":"ok","{ip}":{{"network":{{"provider":"P"}},"detections":{{"proxy":false,"vpn":{vpn},"tor":false,"hosting":{hosting}}}}}}}"#
    )
}

#[tokio::test]
async fn online_results_raise_but_never_hide_errors() {
    let detector = VpnDetector::builder()
        .without_default_databases()
        .source(memory("dc", Category::Datacenter, "47.184.0.0/16"))
        .build_local()
        .unwrap();
    let response = Arc::new(Mutex::new((200, body("47.184.236.91", true, true))));
    let url = serve(Arc::clone(&response));
    let verifier = ProxyCheckVerifier::new().unwrap().base_url(url);
    let ip = "47.184.236.91".parse().unwrap();

    let result = detector.check_online(ip, &verifier).await.unwrap();
    assert_eq!(result.local.verdict, Verdict::ProbablyVpn);
    assert_eq!(result.verdict, Verdict::VeryLikelyVpn);
    assert_eq!(result.kind, vpn_detection::IpKind::Vpn);

    // Cached: the server is not asked again.
    response.lock().unwrap().0 = 429;
    assert!(
        detector
            .check_online(ip, &verifier)
            .await
            .unwrap()
            .online
            .is_ok()
    );

    let other = detector
        .check_online("8.8.8.8".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert!(matches!(other.online, Err(OnlineError::RateLimited { .. })));
    assert_eq!(other.verdict, other.local.verdict);

    // A changed API shape is an error, not "clean".
    *response.lock().unwrap() = (200, r#"{"status":"ok","1.1.1.1":{}}"#.to_owned());
    let changed = detector
        .check_online("1.1.1.1".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert!(matches!(changed.online, Err(OnlineError::Response(_))));

    let private = detector
        .check_online("10.0.0.1".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert!(matches!(private.online, Err(OnlineError::NotPublic(_))));
}

// A free key's answer has the VPN and Tor flags, a paid one the proxy and hosting flags too.
const FREE: &str = r#"{"ip":"47.184.236.91","is_bogon":false,"is_vpn":false,"is_relay":false,"is_tor":true,"is_anycast":false,"relay":{},"tor":{"provider":"","last_seen":"2026-12-23"},"location":{"country":"DE","country_name":"Germany","timezone":"Europe/Berlin"},"asn":{"asn":60729,"name":"Stiftung Erneuerbare Freiheit","prefix":"47.184.236.0/24"},"hostname":""}"#;
const PAID: &str = r#"{"ip":"8.8.8.8","is_vpn":false,"is_tor":false,"is_hosting":false,"is_resproxy":true,"is_dcproxy":false,"is_mobproxy":false,"is_ispproxy":false,"is_pubproxy":false,"vpn":{},"resproxy":{"provider":"netnut","last_seen":"2026-12-20"},"location":{"country":"US","city":"Austin","latitude":30.27,"longitude":-97.74},"asn":{"asn":0,"name":""},"hostname":"host.example.net"}"#;

#[tokio::test]
async fn vpndetection_answers_map_to_an_assessment() {
    let detector = VpnDetector::builder()
        .without_default_databases()
        .source(memory("vpn", Category::Vpn, "203.0.113.0/24"))
        .build_local()
        .unwrap();
    let response = Arc::new(Mutex::new((200, FREE.to_owned())));
    let url = serve(Arc::clone(&response));
    let verifier = VpnDetectionVerifier::new()
        .unwrap()
        .base_url(url)
        .api_key("test-key");

    let tor = detector
        .check_online("47.184.236.91".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert_eq!(tor.kind, IpKind::Tor);
    let online = tor.online.unwrap();
    assert_eq!(online.summary(), "Tor");
    assert_eq!(online.last_seen.as_deref(), Some("2026-12-23"));
    assert_eq!(online.asn.unwrap().number, 60729);
    assert_eq!(online.location.country_code.as_deref(), Some("DE"));
    assert_eq!(online.hostname, None);

    *response.lock().unwrap() = (200, PAID.to_owned());
    let proxy = detector
        .check_online("8.8.8.8".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert_eq!(proxy.kind, IpKind::ResidentialProxy);
    let online = proxy.online.unwrap();
    assert!(online.proxy && online.residential_proxy && !online.hosting);
    assert_eq!(online.last_seen.as_deref(), Some("2026-12-20"));
    assert_eq!(online.asn, None);
    assert_eq!(online.location.city.as_deref(), Some("Austin"));

    // Without a key the VPN flag can be missing: an error, not "clean".
    *response.lock().unwrap() = (200, FREE.replace(r#""is_vpn":false,"#, ""));
    let missing = detector
        .check_online("1.1.1.1".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert!(matches!(missing.online, Err(OnlineError::Response(_))));
    assert_eq!(missing.verdict, missing.local.verdict);

    // A refused key is not retried and says nothing about the address.
    response.lock().unwrap().0 = 401;
    let refused = detector
        .check_online("9.9.9.9".parse().unwrap(), &verifier)
        .await
        .unwrap();
    assert!(matches!(refused.online, Err(OnlineError::Status(401))));
}
