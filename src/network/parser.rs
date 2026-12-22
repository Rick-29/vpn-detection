use std::collections::HashSet;
use std::net::IpAddr;

use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};

use super::normalize_network;
use crate::{Error, ParseError};

pub(crate) fn parse_ip(text: &str) -> Result<IpAddr, Error> {
    text.trim()
        .parse()
        .map_err(|_| Error::InvalidIp(text.chars().take(80).collect()))
}

/// The non-empty lines of a list with their 1-based numbers, without `#` and `;`
/// comments or a leading byte order mark.
pub(crate) fn entries(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .enumerate()
        .map(|(i, raw)| {
            (
                i + 1,
                raw.split(['#', ';']).next().unwrap_or_default().trim(),
            )
        })
        .filter(|(_, value)| !value.is_empty())
}

/// Parses one IP or CIDR. Host bits are truncated (`1.2.3.4/24` is `1.2.3.0/24`).
pub(crate) fn parse_network(text: &str) -> Result<IpNetwork, &'static str> {
    let (address, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    let ip: IpAddr = address.parse().map_err(|_| "invalid IP address")?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = match prefix {
        Some(p) => p.parse().map_err(|_| "invalid prefix length")?,
        None => max,
    };
    if prefix > max {
        return Err("prefix length out of range");
    }
    // A /0 would flag the whole internet; treat it as a broken feed.
    if prefix == 0 {
        return Err("a /0 range is not allowed");
    }
    IpNetwork::new_truncate(ip, prefix)
        .map(normalize_network)
        .map_err(|_| "invalid network")
}

/// How a list is laid out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListFormat {
    /// One IP or CIDR per line. Any invalid line rejects the list.
    #[default]
    Lines,
    /// IP or CIDR in the first column; the first row may be a header.
    Csv,
    /// Any JSON: every string that is a CIDR range counts, whatever its key. Fits the
    /// files published by AWS, Google Cloud, Azure and Oracle Cloud.
    Json,
}

/// Structured feeds are mostly adjacent fragments (one per city or service), so they
/// are merged into the fewest ranges covering exactly the same addresses.
pub(crate) fn parse(text: &str, format: ListFormat) -> Result<Vec<IpNetwork>, ParseError> {
    match format {
        ListFormat::Lines => parse_list(text),
        ListFormat::Csv => {
            let mut networks = Vec::new();
            for (row, (line, value)) in entries(text).enumerate() {
                let first = value.split(',').next().unwrap_or_default();
                match parse_network(first.trim().trim_matches('"')) {
                    Ok(network) => networks.push(network),
                    Err(_) if row == 0 => {}
                    Err(reason) => return Err(error(line, value, reason)),
                }
            }
            Ok(merge(&networks))
        }
        ListFormat::Json => {
            let strings = text.split('"').filter(|s| s.contains('/'));
            let networks: Vec<_> = strings.filter_map(|s| parse_network(s).ok()).collect();
            Ok(merge(&networks))
        }
    }
}

fn merge(networks: &[IpNetwork]) -> Vec<IpNetwork> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for network in networks {
        match network {
            IpNetwork::V4(n) => v4.push(*n),
            IpNetwork::V6(n) => v6.push(*n),
        }
    }
    let v4 = Ipv4Network::collapse_addresses(&v4);
    let v6 = Ipv6Network::collapse_addresses(&v6);
    v4.into_iter()
        .map(IpNetwork::V4)
        .chain(v6.into_iter().map(IpNetwork::V6))
        .collect()
}

fn error(line: usize, value: &str, reason: &'static str) -> ParseError {
    ParseError {
        line,
        value: value.chars().take(80).collect(),
        reason,
    }
}

/// Parses a newline separated list. `#` and `;` start comments. Duplicates are dropped.
/// Any invalid line rejects the whole list.
fn parse_list(text: &str) -> Result<Vec<IpNetwork>, ParseError> {
    let mut seen = HashSet::new();
    let mut networks = Vec::new();
    for (line, value) in entries(text) {
        let network = parse_network(value).map_err(|reason| error(line, value, reason))?;
        if seen.insert(network) {
            networks.push(network);
        }
    }
    Ok(networks)
}
