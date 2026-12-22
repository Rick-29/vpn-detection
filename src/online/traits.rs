use std::net::IpAddr;

use super::OnlineError;
use crate::AsnInfo;

/// Where an address is used, by a GeoIP database. City and coordinates are a rough guess:
/// often the provider's office or the middle of the region.
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Location {
    pub country: Option<String>,
    /// ISO 3166 code, e.g. `JP`.
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    /// IANA name, e.g. `Asia/Tokyo`.
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// What a third-party service says about an address.
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct OnlineAssessment {
    pub vpn: bool,
    pub proxy: bool,
    pub tor: bool,
    pub hosting: bool,
    /// `proxy` on a home or mobile connection.
    pub residential_proxy: bool,
    /// Attacks were seen from this address.
    pub compromised: bool,
    /// 0 to 100: how sure the service is of what it detected. Fades with time.
    pub confidence: Option<u8>,
    /// When the detected use was last seen, as given by the service (ISO 8601).
    pub last_seen: Option<String>,
    pub provider: Option<String>,
    pub asn: Option<AsnInfo>,
    pub hostname: Option<String>,
    /// Address range announced by the network, as a CIDR.
    pub range: Option<String>,
    /// `Residential`, `Wireless`, `Business` or `Hosting`.
    pub network_type: Option<String>,
    pub location: Location,
}

impl OnlineAssessment {
    /// One line, e.g. `VPN, hosting (95% sure)`.
    pub fn summary(&self) -> String {
        let proxy = if self.residential_proxy {
            "residential proxy"
        } else {
            "proxy"
        };
        let found: Vec<&str> = [
            (self.vpn, "VPN"),
            (self.tor, "Tor"),
            (self.proxy, proxy),
            (self.hosting, "hosting"),
            (self.compromised, "seen attacking"),
        ]
        .into_iter()
        .filter_map(|(yes, name)| yes.then_some(name))
        .collect();
        match (found.is_empty(), self.confidence) {
            (true, _) => "nothing detected".to_owned(),
            (false, Some(sure)) => format!("{} ({sure}% sure)", found.join(", ")),
            (false, None) => found.join(", "),
        }
    }

    /// Current offset of the location's timezone in minutes east of UTC.
    pub fn utc_offset(&self) -> Option<i32> {
        let zone = jiff::tz::TimeZone::get(self.location.timezone.as_deref()?).ok()?;
        Some(zone.to_offset(jiff::Timestamp::now()).seconds() / 60)
    }
}

/// Implement this to plug in another IP intelligence API.
///
/// Calling it **discloses the address** to that service.
#[async_trait::async_trait]
pub trait OnlineIpVerifier: Send + Sync {
    async fn verify(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError>;
}
