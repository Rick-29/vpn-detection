#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::{info, memory};
use vpn_detection::{Category, DatabaseError, Error, IpKind, Source, Verdict, VpnDetector};

fn detector() -> VpnDetector {
    VpnDetector::builder()
        .source(memory(
            "vpn",
            Category::Vpn,
            "198.51.100.0/24\n2001:db8:1::/48",
        ))
        .source(memory(
            "dc",
            Category::Datacenter,
            "47.184.0.0/16\n2001:db8:2::/48",
        ))
        .build_local_for_test()
}

trait Build {
    fn build_local_for_test(self) -> VpnDetector;
}

impl Build for vpn_detection::VpnDetectorBuilder {
    fn build_local_for_test(self) -> VpnDetector {
        #[cfg(feature = "remote")]
        let this = self.without_default_databases();
        #[cfg(not(feature = "remote"))]
        let this = self;
        this.build_local().unwrap()
    }
}

#[test]
fn verdicts() {
    let d = detector();
    let verdict = |ip: &str| d.check_str(ip).unwrap().verdict;
    assert_eq!(verdict("198.51.100.7"), Verdict::VeryLikelyVpn);
    assert_eq!(verdict("2001:db8:1::9"), Verdict::VeryLikelyVpn);
    assert_eq!(verdict("47.184.236.91"), Verdict::ProbablyVpn);
    assert_eq!(
        verdict("2a04:7e21:5c3b:81d2:4f9e:6a17:3c08:9f1e"),
        Verdict::MostLikelyNotVpn
    );
    assert_eq!(verdict("192.168.1.1"), Verdict::Unknown);
}

#[test]
fn is_vpn_covers_hosting_and_kind_says_which() {
    let d = detector();
    let kind = |ip: &str| d.check_str(ip).unwrap().kind;
    assert!(d.is_vpn("47.184.236.91".parse().unwrap()));
    assert!(d.is_vpn("::ffff:198.51.100.7".parse().unwrap()));
    assert!(!d.is_vpn("203.0.113.5".parse().unwrap()));
    assert_eq!(kind("47.184.236.91"), IpKind::Datacenter);
    assert_eq!(kind("198.51.100.7"), IpKind::Vpn);
    assert_eq!(kind("203.0.113.5"), IpKind::Normal);
    assert_eq!(kind("192.168.1.1"), IpKind::Unknown);
}

#[test]
fn overlapping_ranges_keep_all_evidence() {
    let d = detector();
    d.add_databases([
        memory("narrow", Category::Vpn, "198.51.100.7"),
        memory("same", Category::Vpn, "198.51.100.0/24"),
    ])
    .unwrap();
    let result = d.check_str("198.51.100.7").unwrap();
    assert_eq!(result.evidence.len(), 3);
    assert_eq!(result.score, 98);
}

#[test]
fn partial_coverage_is_less_certain() {
    let d = VpnDetector::builder()
        .source(memory("vpn", Category::Vpn, "198.51.100.0/24"))
        .build_local_for_test();
    assert_eq!(
        d.check_str("203.0.113.5").unwrap().verdict,
        Verdict::ProbablyNotVpn
    );
    assert_eq!(
        d.check_str("2001:db8::1").unwrap().verdict,
        Verdict::Unknown
    );
}

#[test]
fn batch_and_files() {
    let d = detector();
    let ips = ["198.51.100.1".parse().unwrap(), "8.8.8.8".parse().unwrap()];
    let results = d.check_many(ips).unwrap();
    assert_eq!(results.len(), 2);
    assert!(results[0].verdict.is_likely_vpn() && !results[1].verdict.is_likely_vpn());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ips.txt");
    std::fs::write(&path, "# list\n198.51.100.1\n\n8.8.8.8 # dns\n").unwrap();
    assert_eq!(d.check_files([&path, &path]).unwrap().len(), 2);
    assert_eq!(d.check_file(&path).unwrap(), results);
}

#[test]
fn bad_input_is_an_error_and_changes_nothing() {
    let d = detector();
    assert!(matches!(d.check_str("nope"), Err(Error::InvalidIp(_))));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list.txt");
    std::fs::write(&path, "203.0.113.1\n203.0.113.0/99\n").unwrap();
    let result = d.add_database(Source::file(info("mine", Category::Vpn), &path));
    assert!(matches!(
        result,
        Err(Error::Database(DatabaseError::Parse { ref source, .. })) if source.line == 2
    ));
    assert!(matches!(
        d.add_database(memory("vpn", Category::Vpn, "203.0.113.1")),
        Err(Error::Database(DatabaseError::DuplicateId(_)))
    ));
    assert_eq!(d.databases(), ["vpn", "dc"]);
}

#[test]
fn custom_files_can_be_reloaded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list.txt");
    std::fs::write(&path, "203.0.113.1\n").unwrap();
    let d = VpnDetector::builder()
        .source(Source::file(info("mine", Category::Vpn), &path))
        .build_local_for_test();
    std::fs::write(&path, "203.0.113.2\n").unwrap();
    d.reload().unwrap();
    assert!(d.is_vpn("203.0.113.2".parse().unwrap()));
    assert!(!d.is_vpn("203.0.113.1".parse().unwrap()));
}

#[test]
fn rejects_dangerous_input() {
    use vpn_detection::Dataset;
    assert!(Dataset::parse(info("a", Category::Vpn), "0.0.0.0/0").is_err());
    assert!(Dataset::parse(info("a", Category::Vpn), "# only comments\n").is_err());
    assert!(vpn_detection::DatabaseInfo::new("../x", Category::Vpn).is_err());
}

#[test]
fn each_address_has_one_kind_and_matching_checks() {
    let d = detector();
    d.add_databases([
        memory("hosted-dns", Category::Datacenter, "8.8.8.0/24"),
        memory("my-dns", Category::Dns, "203.0.113.53"),
    ])
    .unwrap();
    // (address, kind, is_vpn, is_datacenter, is_dns, is_user)
    for (ip, kind, vpn, dc, dns, user) in [
        ("198.51.100.7", IpKind::Vpn, true, false, false, false),
        (
            "47.184.236.91",
            IpKind::Datacenter,
            true,
            true,
            false,
            false,
        ),
        ("8.8.8.8", IpKind::Dns, false, false, true, false),
        ("8.8.8.9", IpKind::Datacenter, true, true, false, false),
        (
            "2606:4700:4700::1111",
            IpKind::Dns,
            false,
            false,
            true,
            false,
        ),
        ("203.0.113.53", IpKind::Dns, false, false, true, false),
        ("203.0.113.5", IpKind::Normal, false, false, false, true),
        ("10.0.0.1", IpKind::Unknown, false, false, false, false),
    ] {
        let ip = ip.parse().unwrap();
        assert_eq!(d.kind(ip), kind, "{ip}");
        assert_eq!(d.check(ip).unwrap().kind, kind, "{ip}");
        assert_eq!(
            (
                d.is_vpn(ip),
                d.is_datacenter(ip),
                d.is_dns(ip),
                d.is_user(ip)
            ),
            (vpn, dc, dns, user),
            "{ip}"
        );
    }
}

/// Batches may use threads and shortcuts, but must give the same answers in the same order.
#[test]
fn batches_agree_with_single_lookups() {
    let list = "9.9.0.0/16\n9.9.9.0/25\n9.9.9.9\n100.64.7.0/24\n10.0.0.0/8\n1.0.0.0/7\n2.2.2.2";
    let d = detector();
    d.add_databases([
        memory("batch-vpn", Category::Vpn, list),
        memory("batch-dc", Category::Datacenter, "9.0.0.0/8\n9.9.9.128/26"),
        memory("batch-relay", Category::Relay, "9.9.9.64/27\n1.1.0.0/16"),
    ])
    .unwrap();
    let mut ips: Vec<std::net::IpAddr> = (0..60_000u32)
        .map(|i| std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761)).into())
        .collect();
    // Every address around the interesting edges.
    for block in [
        "9.9.9.0",
        "9.9.8.0",
        "9.10.0.0",
        "1.1.1.0",
        "2.2.2.0",
        "3.0.0.0",
        "8.8.8.0",
        "0.0.0.0",
        "10.255.255.0",
        "11.0.0.0",
        "100.63.255.0",
        "100.64.7.0",
        "255.255.255.0",
    ] {
        let start = u32::from(block.parse::<std::net::Ipv4Addr>().unwrap());
        ips.extend((0..=255).map(|i| std::net::IpAddr::from(std::net::Ipv4Addr::from(start + i))));
    }
    ips.push("2001:db8:1::9".parse().unwrap());
    let kinds = d.kinds(&ips);
    let checks = d.check_many(ips.iter().copied()).unwrap();
    assert_eq!((kinds.len(), checks.len()), (ips.len(), ips.len()));
    for ((ip, kind), check) in ips.iter().zip(kinds).zip(checks) {
        assert_eq!((check.ip, check.kind), (*ip, kind));
        assert_eq!(d.kind(*ip), kind, "{ip}");
    }
}

#[test]
fn names_can_be_aligned_in_columns() {
    assert_eq!(format!("{:<5}|", IpKind::Vpn), "VPN  |");
    assert_eq!(format!("{:>8}|", Verdict::Unknown), " unknown|");
}
