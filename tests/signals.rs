//! Private relay, nearby IPv6 servers, hosting ASNs, feed formats and data age.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::net::IpAddr;

use common::{info, memory};
use vpn_detection::{
    AsnError, AsnInfo, AsnLookup, Category, Dataset, IpKind, ListFormat, Verdict, VpnDetector,
    VpnDetectorBuilder,
};

fn builder() -> VpnDetectorBuilder {
    let builder = VpnDetector::builder();
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    builder
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// `kind` takes a faster path than `check`; they must always agree.
fn kind(d: &VpnDetector, text: &str) -> IpKind {
    let kind = d.kind(ip(text));
    assert_eq!(d.check_str(text).unwrap().kind, kind, "{text}");
    kind
}

#[test]
fn relay_wins_over_vpn_and_datacenter_lists() {
    let d = builder()
        .source(memory("v", Category::Vpn, "172.224.226.0/24"))
        .source(memory("d", Category::Datacenter, "172.224.0.0/12"))
        .source(memory("r", Category::Relay, "172.224.226.0/27"))
        .build_local()
        .unwrap();
    assert_eq!(kind(&d, "172.224.226.1"), IpKind::PrivateRelay);
    let relay = ip("172.224.226.1");
    assert!(d.is_relay(relay) && !d.is_vpn(relay) && !d.is_user(relay));
    let result = d.check(relay).unwrap();
    assert_eq!(result.verdict, Verdict::ProbablyNotVpn);
    assert_eq!(result.evidence.len(), 3);
    assert_eq!(kind(&d, "172.224.226.99"), IpKind::Vpn);
}

#[test]
fn relay_data_alone_says_nothing_about_other_addresses() {
    let d = builder()
        .source(memory("r", Category::Relay, "172.224.226.0/27"))
        .build_local()
        .unwrap();
    assert_eq!(kind(&d, "8.8.4.5"), IpKind::Unknown);
}

#[test]
fn neighbours_of_a_listed_ipv6_server_are_weaker_evidence() {
    let list = "2a00:1:2:3::5\n2a00:1:2:3::6\n2a00:1:2:4::/64";
    let d = builder()
        .source(memory("v", Category::Vpn, list))
        .source(memory("d", Category::Datacenter, "2a01::/32"))
        .build_local()
        .unwrap();
    let exact = d.check_str("2a00:1:2:3::6").unwrap();
    assert_eq!(
        (exact.verdict, exact.evidence.len()),
        (Verdict::VeryLikelyVpn, 1)
    );

    assert_eq!(kind(&d, "2a00:1:2:3::99"), IpKind::Datacenter);
    let near = d.check_str("2a00:1:2:3::99").unwrap();
    assert_eq!((near.verdict, near.score), (Verdict::ProbablyVpn, 70));
    assert!(near.evidence.len() == 1 && near.evidence[0].nearby);
    assert!(!near.has(Category::Vpn));

    // Next /64; and a listed /64 says nothing about the one after it.
    assert_eq!(kind(&d, "2a00:1:2:2::1"), IpKind::Normal);
    assert_eq!(kind(&d, "2a00:1:2:5::1"), IpKind::Normal);
}

struct Asn(u32);

impl AsnLookup for Asn {
    fn lookup(&self, _: IpAddr) -> Result<Option<AsnInfo>, AsnError> {
        Ok(Some(AsnInfo {
            number: self.0,
            organization: None,
        }))
    }
}

#[test]
fn hosting_companies_count_as_datacenter() {
    let build = |asn, extra: Option<u32>| {
        builder()
            .source(memory("v", Category::Vpn, "198.51.100.0/24"))
            .asn(Asn(asn))
            .hosting_asns(extra)
            .build_local()
            .unwrap()
    };
    let ovh = build(16276, None);
    assert_eq!(kind(&ovh, "8.8.4.5"), IpKind::Datacenter);
    assert_eq!(kind(&ovh, "198.51.100.1"), IpKind::Vpn);
    assert_eq!(
        ovh.check_str("8.8.4.5").unwrap().evidence[0]
            .database
            .as_ref(),
        "hosting-asn"
    );
    // Consumer ISPs that the upstream list wrongly includes: MTN and Airtel.
    for isp in [29465, 36873] {
        assert_eq!(kind(&build(isp, None), "8.8.4.5"), IpKind::Normal);
    }
    assert_eq!(
        kind(&build(64500, Some(64500)), "8.8.4.5"),
        IpKind::Datacenter
    );
}

#[test]
fn csv_and_json_feeds() {
    let parse = |text, format| {
        Dataset::parse_as(info("x", Category::Vpn), text, format).map(|d| {
            d.networks()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
    };
    let csv = "range,country\n172.224.226.0/31,GB\n172.224.226.2/31,FR\n2a02:26f7::/64,US,,\n";
    assert_eq!(
        parse(csv, ListFormat::Csv).unwrap(),
        ["172.224.226.0/30", "2a02:26f7::/64"]
    );
    assert!(parse("range\n1.2.3.4\nbroken\n", ListFormat::Csv).is_err());

    let json = r#"{"date":"2026/12/22","url":"https://a/b","prefixes":[
        {"ip_prefix":"3.5.140.0/22"},{"ip_prefix":"3.5.141.0/24"},{"ipv6Prefix":"2600:1f00::/24"},
        {"any":"0.0.0.0/0"}]}"#;
    assert_eq!(
        parse(json, ListFormat::Json).unwrap(),
        ["3.5.140.0/22", "2600:1f00::/24"]
    );
    assert!(parse("<html></html>", ListFormat::Json).is_err());
}

#[test]
fn local_data_has_no_age() {
    let d = builder()
        .source(memory(
            "v",
            Category::Vpn,
            "198.51.100.0/24\n198.51.101.0/24",
        ))
        .max_age(std::time::Duration::ZERO)
        .build_local()
        .unwrap();
    let status = &d.database_status()[0];
    assert_eq!((status.records, status.age()), (2, None));
    assert!(!d.check_str("8.8.4.5").unwrap().stale);
}

#[cfg(feature = "remote")]
#[tokio::test]
async fn old_downloads_make_clean_results_less_certain_until_confirmed() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let url = common::serve(Arc::new(Mutex::new((200, "198.51.100.0/24\n".to_owned()))));
    let build = || {
        let source =
            |id, category| vpn_detection::HttpSource::new(info(id, category), &url).unwrap();
        builder()
            .data_dir(dir.path())
            .remote(source("v", Category::Vpn))
            .remote(source("d", Category::Datacenter))
            .build()
    };
    let clean = |d: &VpnDetector| {
        let result = d.check_str("8.8.4.5").unwrap();
        (result.verdict, result.stale)
    };
    let fresh = build().await.unwrap();
    assert_eq!(clean(&fresh), (Verdict::MostLikelyNotVpn, false));

    // Pretend the download happened in 1970, then in a cache without times.
    let current = std::fs::read_to_string(dir.path().join("current")).unwrap();
    let path = dir.path().join("snapshots").join(current).join("manifest");
    let manifest = std::fs::read_to_string(&path).unwrap();
    let edit = |time: &str| {
        let lines = manifest.lines().map(|line| match line.rsplit_once('\t') {
            Some((rest, _)) => format!("{rest}{time}\n"),
            None => format!("{line}\n"),
        });
        std::fs::write(&path, lines.collect::<String>()).unwrap();
    };
    edit("");
    assert_eq!(
        clean(&build().await.unwrap()),
        (Verdict::MostLikelyNotVpn, false)
    );
    edit("\t1000");
    let old = build().await.unwrap();
    assert_eq!(clean(&old), (Verdict::ProbablyNotVpn, true));
    assert!(
        old.check_str("198.51.100.1")
            .unwrap()
            .verdict
            .is_likely_vpn()
    );

    // The server answers "not modified": same data, now confirmed, also after a restart.
    let report = old.update_databases().await.unwrap();
    assert_eq!(report.unchanged.len(), 2);
    for d in [old, build().await.unwrap()] {
        assert_eq!(clean(&d), (Verdict::MostLikelyNotVpn, false));
        assert!(d.database_status()[0].age().unwrap() < Duration::from_secs(60));
    }
}
