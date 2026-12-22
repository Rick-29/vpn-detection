use std::net::IpAddr;

use super::{AsnInfo, Evidence, IpKind, Verdict};
use crate::Category;

/// Everything known locally about one address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Assessment {
    /// The address that was looked up: plain IPv4 for IPv4-mapped and NAT64 input.
    pub ip: IpAddr,
    pub verdict: Verdict,
    /// VPN, Tor, proxy, hosting, normal or unknown.
    pub kind: IpKind,
    /// 0 (clean) to 100 (certain). A ranking, not a calibrated probability.
    pub score: u8,
    pub evidence: Vec<Evidence>,
    pub asn: Option<AsnInfo>,
    /// The VPN or datacenter data is older than `max_age`, so "nothing matched" means less.
    pub stale: bool,
}

impl Assessment {
    /// `true` if a database of this category lists the address itself (not just a nearby one).
    pub fn has(&self, category: Category) -> bool {
        self.evidence
            .iter()
            .any(|e| e.category == category && !e.nearby)
    }
}
