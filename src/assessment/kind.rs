use crate::Category;

/// What kind of address this is, by the strongest matching category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum IpKind {
    Vpn,
    Tor,
    Proxy,
    /// A proxy on someone's home or mobile connection. Only online verification finds these.
    ResidentialProxy,
    /// A public DNS resolver, even though it sits in a datacenter.
    Dns,
    Datacenter,
    /// iCloud Private Relay or similar: an ordinary user whose address is hidden.
    PrivateRelay,
    /// Nothing matched: treat as a normal user. This is not proof.
    Normal,
    /// No data can say anything about this address.
    Unknown,
}

impl IpKind {
    /// Picks the kind from the categories that matched.
    pub(crate) fn of(has: impl Fn(Category) -> bool, has_data: bool) -> Self {
        // First: relay ranges are published by their operator, while VPN and
        // datacenter lists often include them by mistake.
        if has(Category::Relay) {
            Self::PrivateRelay
        } else if has(Category::Vpn) {
            Self::Vpn
        } else if has(Category::Tor) {
            Self::Tor
        } else if has(Category::Proxy) {
            Self::Proxy
        } else if has(Category::Dns) {
            Self::Dns
        } else if has(Category::Datacenter) {
            Self::Datacenter
        } else if has_data {
            Self::Normal
        } else {
            Self::Unknown
        }
    }
}

impl std::fmt::Display for IpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            Self::Vpn => "VPN",
            Self::Tor => "Tor",
            Self::Proxy => "proxy",
            Self::ResidentialProxy => "residential proxy",
            Self::Dns => "DNS resolver",
            Self::Datacenter => "hosting/datacenter",
            Self::PrivateRelay => "private relay",
            Self::Normal => "normal",
            Self::Unknown => "unknown",
        })
    }
}
