//! Bugs that were fixed; each test failed before its fix.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::{info, memory};
use vpn_detection::{Category, Dataset, IpKind, VpnDetector, VpnDetectorBuilder};

fn builder() -> VpnDetectorBuilder {
    let builder = VpnDetector::builder();
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    builder
}

#[test]
fn non_routable_addresses_are_not_normal_users() {
    let d = builder()
        .source(memory("v", Category::Vpn, "198.51.100.0/24\n2001:db8::/48"))
        .source(memory(
            "d",
            Category::Datacenter,
            "47.184.0.0/16\n2001:470::/32",
        ))
        .build_local()
        .unwrap();
    for ip in [
        "100.64.0.1",
        "0.1.2.3",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "ff02::1",
        "fec0::1",
        "100::1",
    ] {
        let ip = ip.parse().unwrap();
        assert_eq!(d.kind(ip), IpKind::Unknown, "{ip}");
        assert!(!d.is_user(ip), "{ip}");
    }
}

#[test]
fn ipv4_mapped_list_entries_match() {
    let list = "::ffff:203.0.113.7\n::ffff:198.51.100.0/120\n203.0.113.7";
    let dataset = Dataset::parse(info("v", Category::Vpn), list).unwrap();
    assert_eq!(dataset.networks().len(), 2);
    let d = builder()
        .source(memory("v", Category::Vpn, list))
        .build_local()
        .unwrap();
    for ip in ["203.0.113.7", "::ffff:203.0.113.7", "198.51.100.9"] {
        assert!(d.is_vpn(ip.parse().unwrap()), "{ip}");
    }
    // All of IPv4, as found in bogon lists, must not flag the whole internet.
    let d = builder()
        .source(memory("v", Category::Vpn, "::ffff:0:0/96\n203.0.113.7"))
        .build_local()
        .unwrap();
    assert!(!d.is_vpn("8.8.4.5".parse().unwrap()));
}

#[test]
fn nat64_addresses_are_checked_as_their_ipv4_address() {
    let d = builder()
        .source(memory("v", Category::Vpn, "198.51.100.0/24"))
        .build_local()
        .unwrap();
    assert!(d.is_vpn("64:ff9b::198.51.100.7".parse().unwrap()));
}

#[test]
fn ip_files_may_have_a_bom_and_semicolon_comments() {
    let d = builder()
        .source(memory("v", Category::Vpn, "198.51.100.0/24"))
        .build_local()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ips.txt");
    std::fs::write(&path, "\u{feff}198.51.100.1 ; office\r\n; note\r\n").unwrap();
    assert_eq!(d.check_file(&path).unwrap().len(), 1);
}

#[cfg(feature = "remote")]
mod remote {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::common::serve;
    use vpn_detection::{DatabaseError, DatabaseInfo, HttpSource, VpnDatabase};

    fn http(id: &str, body: &str) -> HttpSource {
        let url = serve(Arc::new(Mutex::new((200, body.to_owned()))));
        HttpSource::new(info(id, Category::Vpn), url).unwrap()
    }

    /// Returns the same network twice, as a custom database may.
    struct Repeats;

    #[async_trait::async_trait]
    impl VpnDatabase for Repeats {
        fn info(&self) -> DatabaseInfo {
            info("repeats", Category::Vpn)
        }

        async fn fetch(&self, _: Option<&str>) -> Result<vpn_detection::Fetched, DatabaseError> {
            let ip: std::net::IpAddr = "203.0.113.1".parse().unwrap();
            let network = vpn_detection::IpNetwork::from(ip);
            Ok(vpn_detection::Fetched::Updated {
                dataset: Dataset::new(self.info(), vec![network, network])?,
                revision: None,
            })
        }
    }

    #[tokio::test]
    async fn custom_database_with_duplicates_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..2 {
            let d = builder().data_dir(dir.path()).remote(Repeats).build().await;
            assert!(d.unwrap().is_vpn("203.0.113.1".parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn update_picks_up_what_another_process_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let body = Arc::new(Mutex::new((200, "203.0.113.1\n".to_owned())));
        let source = HttpSource::new(info("a", Category::Vpn), serve(Arc::clone(&body))).unwrap();
        let build = || {
            builder()
                .data_dir(dir.path())
                .remote(source.clone())
                .build()
        };
        let long_running = build().await.unwrap();

        // Another process replaces the shared cache.
        let current = std::fs::read_to_string(dir.path().join("current")).unwrap();
        let list = dir.path().join("snapshots").join(current).join("a.txt");
        std::fs::write(list, "203.0.113.2/32\n").unwrap();

        let report = long_running.update_databases().await.unwrap();
        assert_eq!(report.unchanged.len(), 1);
        assert!(long_running.is_vpn("203.0.113.2".parse().unwrap()));
    }

    #[tokio::test]
    async fn without_defaults_ignores_other_cached_databases() {
        let dir = tempfile::tempdir().unwrap();
        let first = builder()
            .data_dir(dir.path())
            .remote(http("old", "203.0.113.1"));
        first.build().await.unwrap();
        let second = builder()
            .data_dir(dir.path())
            .remote(http("new", "203.0.113.2"));
        let d = second.build().await.unwrap();
        assert_eq!(d.databases(), ["new"]);
    }
}
