use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::normalize;
use crate::Error;

/// How an address is written, and what the notation says about it.
///
/// There are two IP versions, and each has its own notation:
///
/// * **IPv4** is 32 bits, written as four decimal bytes: `47.184.236.91`.
/// * **IPv6** is 128 bits. Sixteen decimal bytes would be unreadable, so it is written
///   as eight 16-bit groups in hexadecimal, with one run of zeros shortened to `::`.
///
/// The other formats are IPv6 addresses that carry an IPv4 address inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum IpFormat {
    /// `47.184.236.91`
    Ipv4,
    /// `2a04:7e21:5c3b:81d2:4f9e:6a17:3c08:9f1e`
    Ipv6,
    /// `::ffff:47.184.236.91`: an IPv4 client seen by a dual-stack (IPv6) socket.
    Ipv4Mapped,
    /// `64:ff9b::47.184.236.91`: an IPv4 host reached through a NAT64 gateway.
    Nat64,
    /// `2002:2fb8:ec5b::1`: 6to4, IPv6 tunneled over the IPv4 address in it.
    SixToFour,
    /// `2001:0:...`: Teredo, IPv6 tunneled through NAT from the IPv4 address in it.
    Teredo,
}

impl fmt::Display for IpFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
            Self::Ipv4Mapped => "IPv4-mapped IPv6",
            Self::Nat64 => "NAT64 IPv6",
            Self::SixToFour => "6to4 IPv6",
            Self::Teredo => "Teredo IPv6",
        })
    }
}

/// Where an address is meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum IpScope {
    /// Routable on the internet.
    Public,
    /// Home or office network: `192.168.0.0/16`, `10.0.0.0/8`, `fc00::/7`, ...
    Private,
    /// Between an ISP and its customers (carrier-grade NAT): `100.64.0.0/10`.
    CarrierNat,
    /// This machine: `127.0.0.0/8`, `::1`.
    Loopback,
    /// This network segment only: `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    Multicast,
    /// Set aside for examples: `203.0.113.0/24`, `2001:db8::/32`, ...
    Documentation,
    /// "No address": `0.0.0.0`, `::`.
    Unspecified,
    /// Any other range that is not in use on the internet.
    Reserved,
}

impl IpScope {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match normalize(ip) {
            IpAddr::V4(v4) => Self::of_v4(v4),
            IpAddr::V6(v6) => Self::of_v6(v6),
        }
    }

    fn of_v4(ip: Ipv4Addr) -> Self {
        match ip.octets() {
            [0, 0, 0, 0] => Self::Unspecified,
            [127, ..] => Self::Loopback,
            [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => Self::Private,
            [100, 64..=127, ..] => Self::CarrierNat,
            [169, 254, ..] => Self::LinkLocal,
            [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => Self::Documentation,
            [224..=239, ..] => Self::Multicast,
            // "This network", protocol assignments, benchmarking, future use, broadcast.
            [0, ..] | [192, 0, 0, _] | [198, 18..=19, ..] | [240..=255, ..] => Self::Reserved,
            _ => Self::Public,
        }
    }

    fn of_v6(ip: Ipv6Addr) -> Self {
        match ip.segments() {
            [0, 0, 0, 0, 0, 0, 0, 0] => Self::Unspecified,
            [0, 0, 0, 0, 0, 0, 0, 1] => Self::Loopback,
            // fc00::/7 and its deprecated predecessor fec0::/10.
            [0xfc00..=0xfdff | 0xfec0..=0xfeff, ..] => Self::Private,
            [0xfe80..=0xfebf, ..] => Self::LinkLocal,
            [0xff00..=0xffff, ..] => Self::Multicast,
            [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..] => Self::Documentation,
            // The only block assigned for public use so far.
            [0x2000..=0x3fff, ..] => Self::Public,
            _ => Self::Reserved,
        }
    }
}

impl fmt::Display for IpScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::CarrierNat => "carrier-grade NAT",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::Multicast => "multicast",
            Self::Documentation => "documentation",
            Self::Unspecified => "unspecified",
            Self::Reserved => "reserved",
        })
    }
}

/// What an address says about itself. Needs no database.
///
/// ```
/// use vpn_detection::{IpFormat, IpInfo, IpScope};
///
/// let info: IpInfo = "::ffff:47.184.236.91".parse()?;
/// assert_eq!(info.format, IpFormat::Ipv4Mapped);
/// assert_eq!(info.scope, IpScope::Public);
/// assert_eq!(info.canonical.to_string(), "47.184.236.91");
/// # Ok::<(), vpn_detection::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct IpInfo {
    /// The address as given.
    pub ip: IpAddr,
    /// The address the detector looks up: plain IPv4 for IPv4-mapped and NAT64.
    pub canonical: IpAddr,
    pub format: IpFormat,
    pub scope: IpScope,
    /// The IPv4 address inside an IPv6 one. For 6to4 and Teredo that is the tunnel's
    /// IPv4 end, chosen by the sender, so do not treat it as verified.
    pub embedded_ipv4: Option<Ipv4Addr>,
}

impl IpInfo {
    pub fn new(ip: IpAddr) -> Self {
        let canonical = normalize(ip);
        let (format, embedded_ipv4) = match (ip, canonical) {
            (IpAddr::V4(_), _) => (IpFormat::Ipv4, None),
            (IpAddr::V6(v6), IpAddr::V4(v4)) if v6.to_ipv4_mapped().is_some() => {
                (IpFormat::Ipv4Mapped, Some(v4))
            }
            (IpAddr::V6(_), IpAddr::V4(v4)) => (IpFormat::Nat64, Some(v4)),
            (IpAddr::V6(v6), IpAddr::V6(_)) => match v6.octets() {
                [0x20, 0x02, a, b, c, d, ..] => {
                    (IpFormat::SixToFour, Some(Ipv4Addr::new(a, b, c, d)))
                }
                // Teredo stores the client address with every bit flipped.
                [0x20, 0x01, 0, 0, .., a, b, c, d] => {
                    (IpFormat::Teredo, Some(Ipv4Addr::new(!a, !b, !c, !d)))
                }
                _ => (IpFormat::Ipv6, None),
            },
        };
        Self {
            ip,
            canonical,
            format,
            scope: IpScope::of(ip),
            embedded_ipv4,
        }
    }

    /// The address as one number, as some databases store it.
    pub fn decimal(&self) -> u128 {
        match self.ip {
            IpAddr::V4(v4) => v4.to_bits().into(),
            IpAddr::V6(v6) => v6.to_bits(),
        }
    }

    /// The address with nothing shortened: `2001:0db8:0000:...` for IPv6.
    pub fn expanded(&self) -> String {
        match self.ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => v6.segments().map(|s| format!("{s:04x}")).join(":"),
        }
    }
}

impl From<IpAddr> for IpInfo {
    fn from(ip: IpAddr) -> Self {
        Self::new(ip)
    }
}

impl FromStr for IpInfo {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        super::parse_ip(text).map(Self::new)
    }
}
