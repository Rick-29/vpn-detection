use std::net::IpAddr;

use crate::AsnError;

/// Autonomous system that announces an address. Context only, never proof.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct AsnInfo {
    pub number: u32,
    pub organization: Option<String>,
}

/// Optional enrichment. `Ok(None)` means "no record", which is not an error.
pub trait AsnLookup: Send + Sync {
    fn lookup(&self, ip: IpAddr) -> Result<Option<AsnInfo>, AsnError>;
}
