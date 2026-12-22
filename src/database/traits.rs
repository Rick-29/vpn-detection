use super::{DatabaseInfo, Dataset};
use crate::DatabaseError;

/// Result of fetching a remote database.
#[derive(Debug)]
pub enum Fetched {
    /// The cached copy is still current.
    NotModified,
    Updated {
        dataset: Dataset,
        /// Opaque revision (e.g. an ETag), handed back on the next fetch.
        revision: Option<String>,
    },
}

/// Implement this to add your own downloadable database (HTTP, internal API, ...).
#[async_trait::async_trait]
pub trait VpnDatabase: Send + Sync {
    fn info(&self) -> DatabaseInfo;

    /// `revision` is the value returned by the last successful fetch, if any.
    async fn fetch(&self, revision: Option<&str>) -> Result<Fetched, DatabaseError>;
}
