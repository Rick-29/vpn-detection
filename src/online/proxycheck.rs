use std::net::IpAddr;
use std::time::Duration;

use reqwest::{Client, StatusCode, header};
use serde_json::Value;

use super::cache::Cache;
use super::{Location, OnlineAssessment, OnlineError, OnlineIpVerifier, clean};
use crate::AsnInfo;

const BASE: &str = "https://proxycheck.io/v3/";
const MAX_BODY: usize = 64 * 1024;

/// [proxycheck.io](https://proxycheck.io) v3. Works without a key at a low daily quota.
///
/// Every verified address is sent to proxycheck.io.
pub struct ProxyCheckVerifier {
    client: Client,
    base: String,
    key: Option<String>,
    cache: Cache,
}

impl ProxyCheckVerifier {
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

    /// Point at another endpoint (self-hosted mirror or a test server).
    pub fn base_url(mut self, base: impl Into<String>) -> Self {
        self.base = base.into();
        self
    }

    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache = Cache::new(ttl);
        self
    }

    async fn request(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError> {
        // `without_url` keeps the API key and address out of error messages.
        let http = |e: reqwest::Error| OnlineError::Http(e.without_url());
        let mut url = reqwest::Url::parse(&format!("{}{ip}", self.base))
            .map_err(|_| OnlineError::Response("invalid base URL".into()))?;
        if let Some(key) = &self.key {
            url.query_pairs_mut().append_pair("key", key);
        }
        let mut response = self.client.get(url).send().await.map_err(http)?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()?.parse().ok())
                .map(Duration::from_secs);
            return Err(OnlineError::RateLimited { retry_after });
        }
        if !response.status().is_success() {
            return Err(OnlineError::Status(response.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(OnlineError::Response("body too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        parse(&body, ip)
    }
}

/// Missing fields are errors: a changed API must never read as "not a VPN".
fn parse(body: &[u8], ip: IpAddr) -> Result<OnlineAssessment, OnlineError> {
    let bad = |what: &str| OnlineError::Response(what.to_owned());
    let json: Value = serde_json::from_slice(body).map_err(|_| bad("not JSON"))?;
    let status = json.get("status").and_then(Value::as_str);
    if !matches!(status, Some("ok" | "warning")) {
        let message = json.get("message").and_then(Value::as_str);
        return Err(bad(message.unwrap_or("status is not ok")));
    }
    // The service may format the address differently than we do (IPv6).
    let entry = json
        .as_object()
        .and_then(|o| o.iter().find(|(k, _)| k.parse() == Ok(ip)))
        .map(|(_, v)| v)
        .ok_or_else(|| bad("address missing"))?;
    let flag = |name: &str| {
        entry
            .get("detections")
            .and_then(|d| d.get(name))
            .and_then(Value::as_bool)
            .ok_or_else(|| bad("detection flags missing"))
    };
    let field = |group: &str, name: &str| entry.get(group).and_then(|g| g.get(name));
    let text = |group, name| field(group, name)?.as_str().map(clean);
    let number = |name| field("location", name)?.as_f64();

    let (proxy, hosting) = (flag("proxy")?, flag("hosting")?);
    let consumer_line = matches!(
        field("network", "type").and_then(Value::as_str),
        Some("Residential" | "Wireless")
    );
    let residential_operator = field("operator", "services")
        .and_then(Value::as_array)
        .is_some_and(|s| s.iter().any(|s| s == "residential_proxies"));
    Ok(OnlineAssessment {
        vpn: flag("vpn")?,
        proxy,
        tor: flag("tor")?,
        hosting,
        residential_proxy: proxy && !hosting && (consumer_line || residential_operator),
        compromised: field("detections", "compromised") == Some(&Value::Bool(true)),
        confidence: field("detections", "confidence")
            .and_then(Value::as_u64)
            .map(|c| c.min(100) as u8),
        last_seen: text("detections", "last_seen"),
        asn: text("network", "asn").and_then(|asn| {
            Some(AsnInfo {
                number: asn.trim_start_matches("AS").parse().ok()?,
                organization: text("network", "organisation"),
            })
        }),
        hostname: text("network", "hostname"),
        // The service does not always start the range at its first address.
        range: text("network", "range")
            .and_then(|r| Some(crate::network::parse_network(&r).ok()?.to_string())),
        network_type: text("network", "type"),
        location: Location {
            country: text("location", "country_name"),
            country_code: text("location", "country_code"),
            region: text("location", "region_name"),
            city: text("location", "city_name"),
            timezone: text("location", "timezone"),
            latitude: number("latitude"),
            longitude: number("longitude"),
        },
        provider: text("network", "provider"),
    })
}

#[async_trait::async_trait]
impl OnlineIpVerifier for ProxyCheckVerifier {
    async fn verify(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError> {
        let ip = ip.to_canonical();
        if let Some(cached) = self.cache.get(ip) {
            return Ok(cached);
        }
        let result = match self.request(ip).await {
            // One retry for transient failures.
            Err(OnlineError::Http(_) | OnlineError::Status(500..)) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                self.request(ip).await
            }
            other => other,
        }?;
        self.cache.put(ip, result.clone());
        Ok(result)
    }
}
