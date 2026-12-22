use std::fs::{File, TryLockError};
use std::path::Path;

use super::atomic::io;
use crate::StorageError;

/// Cross-process lock. The OS releases it when dropped or if the process dies.
pub(crate) struct Lock(#[allow(dead_code)] File);

impl Lock {
    pub(super) fn acquire(path: &Path) -> Result<Self, StorageError> {
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .map_err(io("open", path))?;
        match file.try_lock() {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => Err(StorageError::Locked(path.to_path_buf())),
            Err(TryLockError::Error(e)) => Err(io("lock", path)(e)),
        }
    }
}
