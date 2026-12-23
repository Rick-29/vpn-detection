use std::net::IpAddr;
use std::time::Duration;

use reqwest::Client;
use serde_json::Value;

use super::cache::Cache;
use super::fetch::fetch;
use super::{Location, OnlineAssessment, OnlineError, OnlineIpVerifier, clean};
use crate::AsnInfo;

const BASE: &str = "https://api.vpndetection.io/";

/// [VPNDetection](https://vpndetection.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-vpn-detection-rs).
/// Set its free key: an answer without one can lack the VPN flag, which is an error here.
///
/// A free key answers `vpn` and `tor`. `proxy`, `residential_proxy` and `hosting` need a paid
/// one, and stay `false` without it.
///
/// Every verified address is sent to vpndetection.io.
pub struct VpnDetectionVerifier {
    client: Client,
    base: String,
    key: Option<String>,
    cache: Cache,
}

impl VpnDetectionVerifier {
    pub fn new() -> Result<Self, OnlineError> {
        Ok(Self {
            client: crate::database::client().map_err(OnlineError::Http)?,
            base: BASE.to_owned(),
            key: None,
            cache: Cache::new(Duration::from_secs(3600)),
        })
    }

    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Point at another endpoint (a test server).
    pub fn base_url(mut self, base: impl Into<String>) -> Self {
        self.base = base.into();
        self
    }

    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache = Cache::new(ttl);
        self
    }

    async fn request(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError> {
        let url = reqwest::Url::parse(&format!("{}{ip}", self.base))
            .map_err(|_| OnlineError::Response("invalid base URL".into()))?;
        let mut request = self.client.get(url);
        if let Some(key) = &self.key {
            request = request.bearer_auth(key);
        }
        parse(&fetch(request).await?)
    }
}

/// A missing VPN or Tor flag is an error: it must never read as "not a VPN".
fn parse(body: &[u8]) -> Result<OnlineAssessment, OnlineError> {
    let bad = |what: &str| OnlineError::Response(what.to_owned());
    let json: Value = serde_json::from_slice(body).map_err(|_| bad("not JSON"))?;
    let flag = |name: &str| json.get(name).and_then(Value::as_bool);
    let paid = |name: &str| flag(name).unwrap_or(false);
    let field = |group: &str, name: &str| json.get(group).and_then(|g| g.get(name));
    let text = |group, name| {
        let text = clean(field(group, name)?.as_str()?);
        (!text.is_empty()).then_some(text)
    };
    let number = |name| field("location", name)?.as_f64();

    let vpn = flag("is_vpn").ok_or_else(|| bad("VPN flag missing, set an API key"))?;
    let tor = flag("is_tor").ok_or_else(|| bad("Tor flag missing"))?;
    let residential_proxy = paid("is_resproxy") || paid("is_mobproxy");
    let organization = text("asn", "name");
    Ok(OnlineAssessment {
        vpn,
        proxy: residential_proxy
            || paid("is_dcproxy")
            || paid("is_ispproxy")
            || paid("is_pubproxy"),
        tor,
        hosting: paid("is_hosting"),
        residential_proxy,
        compromised: false,
        confidence: None,
        last_seen: [
            "vpn", "tor", "resproxy", "mobproxy", "dcproxy", "ispproxy", "pubproxy",
        ]
        .into_iter()
        .find_map(|group| text(group, "last_seen")),
        provider: organization.clone(),
        // 0 when no announcement covers the address.
        asn: field("asn", "asn")
            .and_then(Value::as_u64)
            .and_then(|number| u32::try_from(number).ok())
            .filter(|number| *number != 0)
            .map(|number| AsnInfo {
                number,
                organization,
            }),
        hostname: json
            .get("hostname")
            .and_then(Value::as_str)
            .map(clean)
            .filter(|name| !name.is_empty()),
        range: text("asn", "prefix"),
        network_type: None,
        location: Location {
            country: text("location", "country_name"),
            country_code: text("location", "country"),
            region: text("location", "region"),
            city: text("location", "city"),
            timezone: text("location", "timezone"),
            latitude: number("latitude"),
            longitude: number("longitude"),
        },
    })
}

#[async_trait::async_trait]
impl OnlineIpVerifier for VpnDetectionVerifier {
    async fn verify(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError> {
        let ip = ip.to_canonical();
        if let Some(cached) = self.cache.get(ip) {
            return Ok(cached);
        }
        let result = self.request(ip).await?;
        self.cache.put(ip, result.clone());
        Ok(result)
    }
}
