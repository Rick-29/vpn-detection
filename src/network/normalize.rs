use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ip_network::IpNetwork;

/// The IPv4 host behind an IPv4-mapped (`::ffff:a.b.c.d`) or NAT64
/// (`64:ff9b::a.b.c.d`) address. Both are only another spelling of that host.
fn as_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => {
            let [.., a, b, c, d] = ip.octets();
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

/// Maps every spelling of an IPv4 host to plain IPv4, so all match the same ranges.
pub(crate) fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => as_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// [`normalize`] for list entries. A range covering all of IPv4 (`::ffff:0:0/96`,
/// common in bogon lists) is left alone, so it matches nothing instead of everything.
pub(crate) fn normalize_network(network: IpNetwork) -> IpNetwork {
    let IpNetwork::V6(v6) = network else {
        return network;
    };
    match (as_ipv4(v6.network_address()), v6.netmask().checked_sub(96)) {
        (Some(v4), Some(prefix @ 1..)) => IpNetwork::new_truncate(v4, prefix).unwrap_or(network),
        _ => network,
    }
}
