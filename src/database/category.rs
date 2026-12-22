/// What a database says about the addresses it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Category {
    Vpn,
    Datacenter,
    Proxy,
    Tor,
    /// Public DNS resolvers.
    Dns,
    /// Privacy relays for ordinary users, such as iCloud Private Relay.
    Relay,
}

impl Category {
    pub const ALL: [Category; 6] = [
        Self::Vpn,
        Self::Datacenter,
        Self::Proxy,
        Self::Tor,
        Self::Dns,
        Self::Relay,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vpn => "vpn",
            Self::Datacenter => "datacenter",
            Self::Proxy => "proxy",
            Self::Tor => "tor",
            Self::Dns => "dns",
            Self::Relay => "relay",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == text)
    }
}
