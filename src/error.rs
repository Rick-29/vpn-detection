use std::path::PathBuf;

use thiserror::Error;

/// Boxed error for user-implemented traits.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A rejected line in an IP / CIDR list.
#[derive(Debug, Error)]
#[error("line {line}: {reason}: {value:?}")]
pub struct ParseError {
    pub line: usize,
    pub value: String,
    pub reason: &'static str,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseError {
    #[error("database `{id}` is not valid")]
    Parse {
        id: String,
        #[source]
        source: ParseError,
    },
    #[error("database `{0}` contains no records")]
    Empty(String),
    #[error("database `{id}` is larger than {limit} bytes")]
    TooLarge { id: String, limit: usize },
    #[error("database `{id}` has more than {limit} records")]
    TooManyRecords { id: String, limit: usize },
    #[error("database `{0}` is not UTF-8 text")]
    NotText(String),
    #[error("database id {0:?} must be 1-64 characters of a-z, 0-9, `-` or `_`")]
    InvalidId(String),
    #[error("database id `{0}` is used more than once")]
    DuplicateId(String),
    #[error("could not read {path}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "remote")]
    #[error("request for database `{id}` failed")]
    Http {
        id: String,
        #[source]
        source: reqwest::Error,
    },
    #[cfg(feature = "remote")]
    #[error("database `{id}` returned HTTP status {status}")]
    Status { id: String, status: u16 },
    #[cfg(feature = "remote")]
    #[error("database `{id}` must use https, got {url:?}")]
    InsecureUrl { id: String, url: String },
    /// For errors raised by user-implemented databases.
    #[error("database `{id}` failed")]
    Custom {
        id: String,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StorageError {
    #[error("no platform data directory is available; set one with `data_dir`")]
    NoDataDir,
    #[error("could not {action} {path}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: String },
    #[error("another process is updating (lock held on {0})")]
    Locked(PathBuf),
    #[cfg(feature = "remote")]
    #[error("the async runtime is shutting down")]
    ShuttingDown,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AsnError {
    #[error("could not open ASN database {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: BoxError,
    },
    #[error("ASN lookup failed")]
    Lookup(#[source] BoxError),
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Asn(#[from] AsnError),
    #[error("{0:?} is not an IP address")]
    InvalidIp(String),
    #[error("no database is loaded and none could be obtained")]
    NoData,
    #[error("offline mode: downloading is disabled")]
    Offline,
    /// Bootstrap or strict update failed; lists every source that failed.
    #[cfg(feature = "remote")]
    #[error("update failed: {}", describe(.0))]
    Update(Vec<crate::SourceFailure>),
}

#[cfg(feature = "remote")]
fn describe(failures: &[crate::SourceFailure]) -> String {
    failures
        .iter()
        .map(|f| format!("{}: {}", f.id, error_chain(&f.error)))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(feature = "remote")]
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(c) = cause {
        text.push_str(": ");
        text.push_str(&c.to_string());
        cause = c.source();
    }
    text
}
