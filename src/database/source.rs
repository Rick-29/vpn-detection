use std::path::PathBuf;

use super::{DatabaseInfo, Dataset};
use crate::DatabaseError;

/// A local database: read at startup and again on reload. Never touches the network.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Source {
    /// A list on disk, one IP or CIDR per line.
    File { info: DatabaseInfo, path: PathBuf },
    /// Records already in memory.
    Memory(Dataset),
}

impl Source {
    pub fn file(info: DatabaseInfo, path: impl Into<PathBuf>) -> Self {
        Self::File {
            info,
            path: path.into(),
        }
    }

    pub(crate) fn info(&self) -> &DatabaseInfo {
        match self {
            Self::File { info, .. } => info,
            Self::Memory(dataset) => dataset.info(),
        }
    }

    pub(crate) fn load(&self) -> Result<Dataset, DatabaseError> {
        match self {
            Self::File { info, path } => Dataset::from_file(info.clone(), path),
            Self::Memory(dataset) => Ok(dataset.clone()),
        }
    }
}
