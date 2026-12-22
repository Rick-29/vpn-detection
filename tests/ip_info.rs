#![allow(clippy::unwrap_used)]

use vpn_detection::{Error, IpFormat, IpInfo, IpScope};

fn info(ip: &str) -> IpInfo {
    ip.parse().unwrap()
}

#[test]
fn formats_and_embedded_addresses() {
    // The 6to4 and Teredo samples are the ones in RFC 3056 style and RFC 4380.
    for (ip, format, embedded, canonical) in [
        ("47.184.236.91", IpFormat::Ipv4, None, "47.184.236.91"),
        ("2606:4700::1", IpFormat::Ipv6, None, "2606:4700::1"),
        (
            "::ffff:2fb8:ec5b",
            IpFormat::Ipv4Mapped,
            Some("47.184.236.91"),
            "47.184.236.91",
        ),
        (
            "64:ff9b::2fb8:ec5b",
            IpFormat::Nat64,
            Some("47.184.236.91"),
            "47.184.236.91",
        ),
        (
            "2002:2fb8:ec5b::1",
            IpFormat::SixToFour,
            Some("47.184.236.91"),
            "2002:2fb8:ec5b::1",
        ),
        (
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            IpFormat::Teredo,
            Some("192.0.2.45"),
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ),
    ] {
        let info = info(ip);
        assert_eq!(info.format, format, "{ip}");
        assert_eq!(
            info.embedded_ipv4,
            embedded.map(|e| e.parse().unwrap()),
            "{ip}"
        );
        assert_eq!(
            info.canonical,
            canonical.parse::<std::net::IpAddr>().unwrap(),
            "{ip}"
        );
    }
}

#[test]
fn scopes_including_range_edges() {
    for (scope, ips) in [
        (
            IpScope::Public,
            &[
                "8.8.8.8",
                "100.63.255.255",
                "100.128.0.0",
                "172.15.0.1",
                "172.32.0.1",
                "223.255.255.255",
                "2000::",
                "3fff:1000::",
                "2002::1",
                "::ffff:8.8.8.8",
            ][..],
        ),
        (
            IpScope::Private,
            &[
                "10.0.0.1",
                "172.16.0.0",
                "172.31.255.255",
                "192.168.1.1",
                "fd00::1",
                "fec0::1",
                "::ffff:10.0.0.1",
            ],
        ),
        (IpScope::CarrierNat, &["100.64.0.0", "100.127.255.255"]),
        (IpScope::Loopback, &["127.0.0.53", "::1"]),
        (IpScope::LinkLocal, &["169.254.1.1", "fe80::1", "febf::1"]),
        (
            IpScope::Multicast,
            &["224.0.0.1", "239.255.255.255", "ff02::1"],
        ),
        (
            IpScope::Documentation,
            &[
                "192.0.2.1",
                "198.51.100.1",
                "203.0.113.1",
                "2001:db8::1",
                "3fff:fff::1",
            ],
        ),
        (IpScope::Unspecified, &["0.0.0.0", "::"]),
        (
            IpScope::Reserved,
            &[
                "0.0.0.1",
                "192.0.0.1",
                "198.18.0.1",
                "198.19.255.255",
                "240.0.0.1",
                "255.255.255.255",
                "100::1",
                "4000::1",
            ],
        ),
    ] {
        for ip in ips {
            assert_eq!(info(ip).scope, scope, "{ip}");
        }
    }
}

#[test]
fn text_forms() {
    assert_eq!(
        info("2a04:7e21::9f1e").expanded(),
        "2a04:7e21:0000:0000:0000:0000:0000:9f1e"
    );
    assert_eq!(info("1.2.3.4").expanded(), "1.2.3.4");
    assert!(matches!("nope".parse::<IpInfo>(), Err(Error::InvalidIp(_))));
}
