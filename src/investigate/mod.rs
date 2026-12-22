//! Public records about an address: who registered it, the Tor directory, the route to it.

mod records;
mod route;

use std::net::IpAddr;
use std::time::Duration;

use reqwest::{Client, StatusCode, Url};
use serde_json::Value;

pub use records::{Registration, TorRelay};
pub use route::Hop;

use crate::{IpScope, OnlineError};

const MAX_BODY: usize = 4 * 1024 * 1024;

/// Looks up public records. Each method **discloses the address** to the service it names.
///
/// None of this reveals who is behind a Tor relay, proxy or VPN. A relay only knows its
/// direct neighbours in a chain and nobody publishes them, so a chain cannot be followed
/// back from its last address.
#[derive(Debug, Clone)]
pub struct Investigator {
    client: Client,
    rdap: String,
    onionoo: String,
}

impl Investigator {
    pub fn new() -> Result<Self, OnlineError> {
        Ok(Self {
            client: crate::database::client().map_err(OnlineError::Http)?,
            rdap: "https://rdap.org/".to_owned(),
            onionoo: "https://onionoo.torproject.org/".to_owned(),
        })
    }

    /// Use other servers (a mirror or a test server) for registry and Tor data.
    pub fn base_urls(mut self, rdap: impl Into<String>, onionoo: impl Into<String>) -> Self {
        self.rdap = rdap.into();
        self.onionoo = onionoo.into();
        self
    }

    /// Who the address block is registered to. Asks rdap.org, which forwards to the
    /// responsible registry (RIPE, ARIN, ...).
    pub async fn registration(&self, ip: IpAddr) -> Result<Registration, OnlineError> {
        let ip = public(ip)?;
        let json = self.get(&format!("{}ip/{ip}", self.rdap), &[]).await?;
        Registration::parse(&json).ok_or_else(|| OnlineError::Response("not RDAP".into()))
    }

    /// Tor relays that use the address now or did in the last week; usually none.
    /// Asks the Tor Project's directory.
    pub async fn tor_relays(&self, ip: IpAddr) -> Result<Vec<TorRelay>, OnlineError> {
        let ip = public(ip)?.to_string();
        self.relays(("search", &ip)).await
    }

    /// Relays that declare the same operator, including `relay` itself; at most 50.
    /// They are run by the same people but are not part of the same chain.
    pub async fn tor_family(&self, relay: &TorRelay) -> Result<Vec<TorRelay>, OnlineError> {
        self.relays(("family", &relay.fingerprint)).await
    }

    async fn relays(&self, query: (&str, &str)) -> Result<Vec<TorRelay>, OnlineError> {
        let url = format!("{}details", self.onionoo);
        let json = self.get(&url, &[query, ("limit", "50")]).await?;
        json.get("relays")
            .and_then(Value::as_array)
            .map(|relays| relays.iter().filter_map(TorRelay::parse).collect())
            .ok_or_else(|| OnlineError::Response("relay list missing".into()))
    }

    /// The name that the owner gave the address, through your DNS server.
    /// Must run inside a tokio runtime.
    pub async fn hostname(&self, ip: IpAddr) -> Option<String> {
        let ip = public(ip).ok()?;
        let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok());
        let name = tokio::time::timeout(Duration::from_secs(4), lookup);
        let name = clean(&name.await.ok()?.ok()??);
        // Without a name, some systems return the address itself.
        (!name.is_empty() && name.parse::<IpAddr>().is_err()).then_some(name)
    }

    /// The routers between this machine and the address, nearest first, reported as they
    /// are found. Runs the system's `tracert` or `traceroute`; takes up to a minute.
    pub async fn trace_route(
        &self,
        ip: IpAddr,
        on_hop: impl FnMut(Hop),
    ) -> Result<(), std::io::Error> {
        let ip = public(ip).map_err(std::io::Error::other)?;
        route::trace(ip, on_hop).await
    }

    async fn get(&self, url: &str, query: &[(&str, &str)]) -> Result<Value, OnlineError> {
        let http = |e: reqwest::Error| OnlineError::Http(e.without_url());
        let mut url =
            Url::parse(url).map_err(|_| OnlineError::Response("invalid base URL".into()))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let mut response = self.client.get(url).send().await.map_err(http)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(OnlineError::RateLimited { retry_after: None });
            }
            other => return Err(OnlineError::Status(other.as_u16())),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(OnlineError::Response("body too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| OnlineError::Response("not JSON".into()))
    }
}

fn public(ip: IpAddr) -> Result<IpAddr, OnlineError> {
    let ip = crate::network::normalize(ip);
    match IpScope::of(ip) {
        IpScope::Public => Ok(ip),
        _ => Err(OnlineError::NotPublic(ip)),
    }
}

use crate::online::clean;
