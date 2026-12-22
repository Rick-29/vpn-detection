#[cfg(feature = "remote")]
use std::fs::{self, File};
#[cfg(feature = "remote")]
use std::io::Write;
use std::path::Path;

use crate::StorageError;

pub(super) fn io<'a>(
    action: &'static str,
    path: &'a Path,
) -> impl FnOnce(std::io::Error) -> StorageError + 'a {
    move |source| StorageError::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

/// Writes to a sibling temporary file, syncs it, then renames over the target,
/// so readers see the old or the new content, never half of it.
#[cfg(feature = "remote")]
pub(super) fn write(path: &Path, content: &[u8]) -> Result<(), StorageError> {
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary).map_err(io("create", &temporary))?;
    file.write_all(content).map_err(io("write", &temporary))?;
    file.sync_all().map_err(io("sync", &temporary))?;
    drop(file);
    fs::rename(&temporary, path).map_err(io("replace", path))
}
