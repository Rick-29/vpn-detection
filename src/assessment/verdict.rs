use super::Evidence;
use crate::Category;

/// How sure the detector is, from most to least VPN-like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum Verdict {
    /// On a VPN list.
    VeryLikelyVpn,
    /// Tor, proxy or hosting network, or next to a listed VPN server.
    ProbablyVpn,
    /// Nothing matched, but the databases cannot cover this address fully or are out
    /// of date; or a private relay.
    ProbablyNotVpn,
    /// Nothing matched, and VPN and datacenter data exist for its IP family.
    MostLikelyNotVpn,
    /// Nothing loaded can say anything (no data for this family, or a private address).
    Unknown,
}

impl Verdict {
    /// `true` for [`Verdict::VeryLikelyVpn`] and [`Verdict::ProbablyVpn`].
    pub fn is_likely_vpn(self) -> bool {
        matches!(self, Self::VeryLikelyVpn | Self::ProbablyVpn)
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            Self::VeryLikelyVpn => "very likely VPN",
            Self::ProbablyVpn => "probably VPN",
            Self::ProbablyNotVpn => "probably not VPN",
            Self::MostLikelyNotVpn => "most likely not VPN",
            Self::Unknown => "unknown",
        })
    }
}

/// Which categories have data for the address family being looked up.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Coverage {
    pub(crate) vpn: bool,
    pub(crate) datacenter: bool,
    pub(crate) any: bool,
    pub(crate) stale: bool,
}

/// Returns the verdict and a 0-100 score. The score is a ranking, not a probability.
pub(crate) fn judge(evidence: &[Evidence], coverage: Coverage) -> (Verdict, u8) {
    let has = |category| evidence.iter().any(|e| e.category == category && !e.nearby);
    if has(Category::Relay) {
        (Verdict::ProbablyNotVpn, 30)
    } else if has(Category::Vpn) {
        let mut ids: Vec<&str> = evidence
            .iter()
            .filter(|e| e.category == Category::Vpn && !e.nearby)
            .map(|e| &*e.database)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        let score = if ids.len() > 1 { 98 } else { 92 };
        (Verdict::VeryLikelyVpn, score)
    } else if has(Category::Tor) {
        (Verdict::ProbablyVpn, 85)
    } else if has(Category::Proxy) {
        (Verdict::ProbablyVpn, 75)
    } else if has(Category::Dns) {
        (Verdict::MostLikelyNotVpn, 5)
    } else if evidence.iter().any(|e| e.nearby) {
        (Verdict::ProbablyVpn, 70)
    } else if has(Category::Datacenter) {
        (Verdict::ProbablyVpn, 65)
    } else if coverage.vpn && coverage.datacenter && !coverage.stale {
        (Verdict::MostLikelyNotVpn, 10)
    } else if coverage.any {
        (Verdict::ProbablyNotVpn, 25)
    } else {
        (Verdict::Unknown, 50)
    }
}
