//! Offline-first detection of VPN, proxy, Tor and datacenter IP addresses.
//!
//! Lookups are synchronous and local. Downloading ([`VpnDetector::update_databases`],
//! feature `remote`) and third-party verification (feature `online`) are explicit.
//!
//! A clean result means *no loaded database matched*, not that the address is safe.

// The only `unsafe` in the crate is the opt-in memory mapping.
#![cfg_attr(not(feature = "mmap"), forbid(unsafe_code))]

#[cfg(feature = "asn")]
mod asn;
mod assessment;
mod builder;
mod database;
#[cfg(feature = "online")]
mod details;
mod detector;
mod error;
#[cfg(feature = "investigate")]
mod investigate;
mod network;
#[cfg(feature = "online")]
mod online;
mod snapshot;
mod storage;
#[cfg(feature = "remote")]
mod update;

#[cfg(feature = "asn")]
pub use asn::MaxMindAsn;
pub use assessment::{
    AsnInfo, AsnLookup, Assessment, ConnectionSignals, Evidence, IpKind, ProxyRisk, RiskLevel,
    RiskReason, Verdict,
};
pub use builder::VpnDetectorBuilder;
pub use database::{Category, DatabaseInfo, DatabaseStatus, Dataset, Source};
#[cfg(feature = "remote")]
pub use database::{Fetched, HttpSource, VpnDatabase, default_databases};
#[cfg(feature = "online")]
pub use details::{IpDetails, Section};
pub use detector::VpnDetector;
pub use error::{AsnError, BoxError, DatabaseError, Error, ParseError, StorageError};
#[cfg(feature = "investigate")]
pub use investigate::{Hop, Investigator, Registration, TorRelay};
pub use ip_network::IpNetwork;
pub use network::{IpFormat, IpInfo, IpScope, ListFormat};
#[cfg(feature = "online")]
pub use online::{
    Location, OnlineAssessment, OnlineError, OnlineIpVerifier, ProxyCheckVerifier,
    VerifiedAssessment, VpnDetectionVerifier,
};
#[cfg(feature = "remote")]
pub use update::{SourceFailure, SourceUpdate, UpdateReport};
