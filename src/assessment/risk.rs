use std::time::Duration;

use super::{Assessment, IpKind};

/// What your server and page observed about a connection. Every field is optional.
///
/// These find proxies on addresses that no list has, such as residential ones. Browser
/// values come from the client and can be forged, so they can only raise the risk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionSignals {
    /// Minutes east of UTC in the browser: `-new Date().getTimezoneOffset()`.
    pub browser_utc_offset: Option<i32>,
    /// Minutes east of UTC where the address is, from a GeoIP database.
    /// Filled in from the online verifier when you use one.
    pub ip_utc_offset: Option<i32>,
    /// Round trip of the TCP connection, measured by your server (`TCP_INFO` on Linux).
    ///
    /// Leave it out behind a CDN or load balancer: it would be the round trip to that.
    pub connection_rtt: Option<Duration>,
    /// Round trip to the page's own code, e.g. a WebSocket message that it echoes.
    /// Use the smallest of several, because browsers are often briefly busy.
    pub browser_rtt: Option<Duration>,
}

/// How likely the visitor is behind a proxy or VPN of any kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ProxyRisk {
    /// 0 to 100. A ranking from fixed weights, not a calibrated probability.
    /// 0 means nothing was found, not that the visitor is genuine.
    pub score: u8,
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum RiskLevel {
    /// Below 40.
    Low,
    /// 40 to 74: ask for a captcha or a second factor. Connection clues alone end here.
    Medium,
    /// 75 and up. Still not proof.
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum RiskReason {
    /// A local database matched; see [`Assessment::evidence`].
    Listed,
    /// The online service reports a VPN, Tor, a proxy or hosting.
    ReportedOnline { confidence: Option<u8> },
    /// The online service reports a proxy on a home or mobile connection.
    ResidentialProxy { confidence: Option<u8> },
    /// The online service saw attacks from this address, e.g. from an infected device.
    Compromised,
    /// The browser's clock is this far from local time at the address.
    TimezoneMismatch { minutes: u32 },
    /// The browser answers this much later than the machine holding the connection.
    SlowerThanConnection { gap: Duration },
}

const TIMEZONE_WEIGHT: u8 = 30;
const LATENCY_WEIGHT: u8 = 45;

/// More than the width of the USA: mobile addresses are often located that far off.
const TIMEZONE_TOLERANCE: u32 = 180;
const LATENCY_TOLERANCE: Duration = Duration::from_millis(80);

impl Assessment {
    /// Combines this result with what you observed about the connection.
    pub fn proxy_risk(&self, signals: &ConnectionSignals) -> ProxyRisk {
        combine(self.listed().into_iter().collect(), self.kind, signals)
    }

    pub(crate) fn listed(&self) -> Option<(RiskReason, u8)> {
        self.verdict
            .is_likely_vpn()
            .then_some((RiskReason::Listed, self.score))
    }
}

/// `address` holds overlapping opinions about the address, so only the strongest counts.
/// The connection clues are independent of it and of each other, so they add up.
pub(crate) fn combine(
    address: Vec<(RiskReason, u8)>,
    kind: IpKind,
    signals: &ConnectionSignals,
) -> ProxyRisk {
    let strongest = address.iter().map(|(_, weight)| *weight).max();
    let mut weights: Vec<u8> = strongest.into_iter().collect();
    let mut reasons: Vec<RiskReason> = address.into_iter().map(|(reason, _)| reason).collect();

    if let Some(minutes) = timezone_gap(signals) {
        reasons.push(RiskReason::TimezoneMismatch { minutes });
        weights.push(TIMEZONE_WEIGHT);
    }
    // A private relay ends the connection on the way for every one of its users.
    if let Some(gap) = latency_gap(signals)
        && kind != IpKind::PrivateRelay
    {
        reasons.push(RiskReason::SlowerThanConnection { gap });
        weights.push(LATENCY_WEIGHT);
    }

    // Each clue removes its share of the remaining doubt.
    let doubt = weights.iter().fold(100u32, |doubt, weight| {
        doubt * (100 - u32::from(*weight).min(100)) / 100
    });
    let score = (100 - doubt) as u8;
    ProxyRisk {
        score,
        level: match score {
            0..40 => RiskLevel::Low,
            40..75 => RiskLevel::Medium,
            _ => RiskLevel::High,
        },
        reasons,
    }
}

fn timezone_gap(signals: &ConnectionSignals) -> Option<u32> {
    const DAY: u32 = 24 * 60;
    let real = |offset: &i32| (-12 * 60..=14 * 60).contains(offset);
    let browser = signals.browser_utc_offset.filter(real)?;
    let address = signals.ip_utc_offset.filter(real)?;
    let gap = browser.abs_diff(address);
    // UTC+13 and UTC-11 show the same time of day.
    let gap = gap.min(DAY.abs_diff(gap));
    (gap > TIMEZONE_TOLERANCE).then_some(gap)
}

/// A proxy holds the connection itself, so only the browser's answer covers the whole way.
fn latency_gap(signals: &ConnectionSignals) -> Option<Duration> {
    let connection = signals.connection_rtt?;
    let gap = signals.browser_rtt?.checked_sub(connection)?;
    // Slow lines also vary more, hence the relative limit.
    (gap > LATENCY_TOLERANCE && gap > connection).then_some(gap)
}
