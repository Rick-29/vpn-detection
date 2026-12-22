#![cfg(feature = "online")]
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{memory, serve};
use vpn_detection::{Category, ProxyCheckVerifier, VpnDetector};

fn detector() -> VpnDetector {
    VpnDetector::builder()
        .without_default_databases()
        .source(memory("dc", Category::Datacenter, "47.184.0.0/16"))
        .build_local()
        .unwrap()
}

fn verifier(status: u16, body: &str) -> ProxyCheckVerifier {
    let url = serve(Arc::new(Mutex::new((status, body.to_owned()))));
    ProxyCheckVerifier::new().unwrap().base_url(url)
}

#[tokio::test]
async fn prints_owner_location_and_findings() {
    // The hostname tries to clear the terminal and to reverse the text.
    let body = r#"{"status":"ok","47.184.236.91":{
        "network":{"asn":"AS47583","range":"47.184.239.0/21","hostname":"srv\u001b[2J1.\u202ehstgr.cloud",
            "provider":"Hostinger International Limited","organisation":"Hostinger","type":"Hosting"},
        "location":{"country_name":"France","country_code":"FR","region_name":"Île-de-France",
            "city_name":"Paris","latitude":48.8591,"longitude":-2.99999999,"timezone":"Europe/Paris"},
        "detections":{"proxy":false,"vpn":false,"tor":false,"hosting":true,"confidence":100}}}"#;
    let ip = "47.184.236.91".parse().unwrap();
    let details = detector().details(ip, &verifier(200, body)).await.unwrap();
    let expected = "\
IP details for: 47.184.236.91

Address
  Decimal:       800648283
  Format:        IPv4
  Scope:         public

Network
  Hostname:      srv[2J1.hstgr.cloud
  ASN:           47583
  ISP:           Hostinger International Limited
  Services:      hosting/datacenter
  Range:         47.184.232.0/21

Location
  Country:       France
  State/Region:  Île-de-France
  City:          Paris
  Timezone:      Europe/Paris
  Latitude:      48.8591 (48° 51′ 32.76″ N)
  Longitude:     -2.99999999 (3° 0′ 0.00″ W)

Detection
  Verdict:       probably VPN
  Kind:          hosting/datacenter
  Found in:      dc (47.184.0.0/16)
  Online:        hosting (100% sure)";
    assert_eq!(details.to_string(), expected);
}

#[tokio::test]
async fn local_part_survives_when_the_service_fails() {
    let ip = "::ffff:47.184.236.91".parse().unwrap();
    let details = detector().details(ip, &verifier(403, "")).await.unwrap();
    let text = details.to_string();
    assert!(text.contains("Checked as:    47.184.236.91"), "{text}");
    assert!(
        text.contains("dc (47.184.0.0/16)") && text.contains("status 403"),
        "{text}"
    );
    assert!(!text.contains("Location"), "{text}");
}

#[cfg(feature = "investigate")]
mod investigate {
    use super::*;
    use vpn_detection::{Investigator, OnlineError};

    fn investigator(body: &str) -> Investigator {
        let url = serve(Arc::new(Mutex::new((200, body.to_owned()))));
        Investigator::new().unwrap().base_urls(url.clone(), url)
    }

    #[tokio::test]
    async fn reads_registry_entries() {
        // Shortened real answer; the abuse contact is often inside another entity.
        let body = r#"{"startAddress":"47.184.232.0","endAddress":"47.184.239.255","name":"HOSTINGER-HOSTING",
            "country":"FR","port43":"whois.ripe.net",
            "events":[{"eventAction":"registration","eventDate":"2025-12-09T12:26:33Z"}],
            "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Hostinger"]]],
              "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{"type":"abuse"},"text","abuse@hostinger.com"]]]}]}]}"#;
        let ip = "47.184.236.91".parse().unwrap();
        let found = investigator(body).registration(ip).await.unwrap();
        assert_eq!(found.range.as_deref(), Some("47.184.232.0 - 47.184.239.255"));
        assert_eq!(found.organization.as_deref(), Some("Hostinger"));
        assert_eq!(found.abuse_email.as_deref(), Some("abuse@hostinger.com"));
        assert_eq!(found.registered.as_deref(), Some("2025-12-09T12:26:33Z"));
        assert!(investigator("{}").registration(ip).await.is_err());
    }

    #[tokio::test]
    async fn reads_the_tor_directory() {
        let ip = "171.25.193.25".parse().unwrap();
        let body = r#"{"relays":[{"nickname":"DFRI161","fingerprint":"071B","running":true,
            "flags":["Exit","Fast"],"or_addresses":["171.25.193.25:81"],"country_name":"Sweden"}]}"#;
        let relays = investigator(body).tor_relays(ip).await.unwrap();
        assert_eq!(relays.len(), 1);
        assert!(
            relays
                .iter()
                .all(|r| r.is_exit() && r.running && r.nickname == "DFRI161")
        );
        assert!(
            investigator(r#"{"relays":[]}"#)
                .tor_relays(ip)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(investigator("{}").tor_relays(ip).await.is_err());
    }

    #[tokio::test]
    async fn private_addresses_are_never_sent() {
        let investigator = investigator("{}");
        let ip = "192.168.1.1".parse().unwrap();
        assert!(matches!(
            investigator.registration(ip).await,
            Err(OnlineError::NotPublic(_))
        ));
        assert!(matches!(
            investigator.tor_relays(ip).await,
            Err(OnlineError::NotPublic(_))
        ));
        assert_eq!(investigator.hostname(ip).await, None);
        assert!(investigator.trace_route(ip, |_| ()).await.is_err());
    }
}
