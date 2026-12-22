use std::time::{Duration, SystemTime};

use super::DatabaseInfo;

/// A loaded database and how current it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct DatabaseStatus {
    pub info: DatabaseInfo,
    pub records: usize,
    /// When upstream last delivered or confirmed this data. `None` for local sources.
    pub updated: Option<SystemTime>,
}

impl DatabaseStatus {
    /// Time since [`Self::updated`].
    pub fn age(&self) -> Option<Duration> {
        self.updated.map(|at| at.elapsed().unwrap_or_default())
    }
}
