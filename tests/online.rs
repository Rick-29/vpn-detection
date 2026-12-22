#![cfg(feature = "online")]
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{memory, serve};
use vpn_detection::{Category, OnlineError, ProxyCheckVerifier, Verdict, VpnDetector};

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
