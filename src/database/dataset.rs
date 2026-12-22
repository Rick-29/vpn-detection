use std::collections::HashSet;
use std::path::Path;

use ip_network::IpNetwork;

use super::Category;
use crate::network::{ListFormat, normalize_network, parse};
use crate::{DatabaseError, ParseError};

pub(crate) const MAX_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_RECORDS: usize = 2_000_000;

/// Identity of a database.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct DatabaseInfo {
    /// Stable unique id: `a-z`, `0-9`, `-`, `_`. Used as a file name.
    pub id: String,
    pub category: Category,
}

impl DatabaseInfo {
    pub fn new(id: impl Into<String>, category: Category) -> Result<Self, DatabaseError> {
        let id = id.into();
        let valid = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if valid {
            Ok(Self { id, category })
        } else {
            Err(DatabaseError::InvalidId(id))
        }
    }
}

/// A validated, non-empty list of networks.
#[derive(Debug, Clone)]
pub struct Dataset {
    info: DatabaseInfo,
    networks: Vec<IpNetwork>,
}

impl Dataset {
    /// Duplicates are dropped.
    pub fn new(info: DatabaseInfo, mut networks: Vec<IpNetwork>) -> Result<Self, DatabaseError> {
        let mut seen = HashSet::with_capacity(networks.len());
        networks.retain_mut(|network| {
            *network = normalize_network(*network);
            seen.insert(*network)
        });
        Self::from_unique(info, networks)
    }

    fn from_unique(info: DatabaseInfo, networks: Vec<IpNetwork>) -> Result<Self, DatabaseError> {
        if networks.is_empty() {
            return Err(DatabaseError::Empty(info.id));
        }
        if networks.len() > MAX_RECORDS {
            return Err(DatabaseError::TooManyRecords {
                id: info.id,
                limit: MAX_RECORDS,
            });
        }
        if let Some(bad) = networks.iter().find(|n| n.netmask() == 0) {
            return Err(DatabaseError::Parse {
                id: info.id,
                source: ParseError {
                    line: 0,
                    value: bad.to_string(),
                    reason: "a /0 range is not allowed",
                },
            });
        }
        Ok(Self { info, networks })
    }

    /// Parses newline separated IPs / CIDRs.
    pub fn parse(info: DatabaseInfo, text: &str) -> Result<Self, DatabaseError> {
        Self::parse_as(info, text, ListFormat::Lines)
    }

    pub fn parse_as(
        info: DatabaseInfo,
        text: &str,
        format: ListFormat,
    ) -> Result<Self, DatabaseError> {
        if text.len() > MAX_BYTES {
            return Err(DatabaseError::TooLarge {
                id: info.id,
                limit: MAX_BYTES,
            });
        }
        match parse(text, format) {
            Ok(networks) => Self::from_unique(info, networks),
            Err(source) => Err(DatabaseError::Parse {
                id: info.id,
                source,
            }),
        }
    }

    pub fn from_file(info: DatabaseInfo, path: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        let path = path.as_ref();
        let read = |source| DatabaseError::Read {
            path: path.to_path_buf(),
            source,
        };
        if std::fs::metadata(path).map_err(read)?.len() > MAX_BYTES as u64 {
            return Err(DatabaseError::TooLarge {
                id: info.id,
                limit: MAX_BYTES,
            });
        }
        let text = std::fs::read_to_string(path).map_err(read)?;
        Self::parse(info, &text)
    }

    pub fn info(&self) -> &DatabaseInfo {
        &self.info
    }

    pub fn networks(&self) -> &[IpNetwork] {
        &self.networks
    }

    /// The canonical text form, as persisted on disk.
    #[cfg(feature = "remote")]
    pub(crate) fn to_text(&self) -> String {
        self.networks.iter().map(|n| format!("{n}\n")).collect()
    }
}
