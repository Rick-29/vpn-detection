use std::sync::Arc;

use super::http::{client, github_url};
use super::{Category, DatabaseInfo, HttpSource, VpnDatabase};
use crate::{DatabaseError, ListFormat};

const X4B: &str = "X4BNet/lists_vpn";
const JOE: &str = "Joe12387/open-source-vpn-ip-lists";

const JOE_PROVIDERS: [&str; 10] = [
    "airvpn",
    "ivpn",
    "mullvad",
    "nordvpn",
    "ovpn",
    "pia",
    "protonvpn",
    "riseupvpn",
    "surfshark",
    "windscribe",
];

/// The built-in public feeds. Each keeps its upstream license:
/// X4BNet/lists_vpn, Joe12387/open-source-vpn-ip-lists (CC0-1.0), Tor Project,
/// Amazon Web Services, Apple iCloud Private Relay.
pub fn default_databases() -> Result<Vec<Arc<dyn VpnDatabase>>, DatabaseError> {
    let client = client().map_err(|source| DatabaseError::Http {
        id: "defaults".to_owned(),
        source,
    })?;
    let mut list: Vec<Arc<dyn VpnDatabase>> = Vec::new();
    let mut add = |info, url: String, format| -> Result<(), DatabaseError> {
        let source = HttpSource::with_client(info, url, client.clone())?;
        list.push(Arc::new(source.format(format)));
        Ok(())
    };
    for (category, name) in [(Category::Vpn, "vpn"), (Category::Datacenter, "datacenter")] {
        for family in ["ipv4", "ipv6"] {
            let info = DatabaseInfo::new(format!("x4b-{name}-{family}"), category)?;
            let path = format!("output/{name}/{family}.txt");
            add(info, github_url(X4B, "main", &path), ListFormat::Lines)?;
        }
    }
    for provider in JOE_PROVIDERS {
        let info = DatabaseInfo::new(provider, Category::Vpn)?;
        let path = format!("{provider}.txt");
        add(info, github_url(JOE, "master", &path), ListFormat::Lines)?;
    }
    add(
        DatabaseInfo::new("tor-exit", Category::Tor)?,
        "https://check.torproject.org/torbulkexitlist".to_owned(),
        ListFormat::Lines,
    )?;
    // Google Cloud, Azure and Oracle Cloud publish lists too, but the datacenter feed
    // above already has all of them. It misses about a tenth of AWS.
    add(
        DatabaseInfo::new("aws", Category::Datacenter)?,
        "https://ip-ranges.amazonaws.com/ip-ranges.json".to_owned(),
        ListFormat::Json,
    )?;
    add(
        DatabaseInfo::new("icloud-relay", Category::Relay)?,
        "https://mask-api.icloud.com/egress-ip-ranges.csv".to_owned(),
        ListFormat::Csv,
    )?;
    Ok(list)
}
