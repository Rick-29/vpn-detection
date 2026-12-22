use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "remote")]
use super::atomic;
use super::atomic::io;
use crate::{Category, DatabaseInfo, Dataset, StorageError};

/// A downloaded database as persisted.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    pub(crate) dataset: Dataset,
    #[cfg_attr(not(feature = "remote"), allow(dead_code))]
    pub(crate) revision: Option<String>,
    /// When upstream last delivered or confirmed it.
    pub(crate) updated: SystemTime,
}

/// Layout:
/// ```text
/// <dir>/current              name of the active snapshot
/// <dir>/snapshots/<name>/    manifest + one <id>.txt per database
/// <dir>/update.lock
/// ```
#[derive(Debug, Clone)]
pub(crate) struct Store {
    dir: PathBuf,
}

const HEADER: &str = "vpn-detection 1";

impl Store {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    #[cfg(feature = "remote")]
    pub(crate) fn lock(&self) -> Result<super::lock::Lock, StorageError> {
        fs::create_dir_all(&self.dir).map_err(io("create", &self.dir))?;
        super::lock::Lock::acquire(&self.dir.join("update.lock"))
    }

    fn current(&self) -> Result<Option<String>, StorageError> {
        let path = self.dir.join("current");
        match fs::read_to_string(&path) {
            Ok(name) => {
                let name = name.trim();
                if number(name).is_none() {
                    return Err(corrupt(&path, "bad snapshot name"));
                }
                Ok(Some(name.to_owned()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read", &path)(e)),
        }
    }

    /// The active snapshot, or `None` if nothing was ever saved.
    pub(crate) fn load(&self) -> Result<Option<Vec<Stored>>, StorageError> {
        let Some(name) = self.current()? else {
            return Ok(None);
        };
        let dir = self.dir.join("snapshots").join(name);
        let path = dir.join("manifest");
        let manifest = fs::read_to_string(&path).map_err(io("read", &path))?;
        let mut lines = manifest.lines();
        if lines.next() != Some(HEADER) {
            return Err(corrupt(&path, "unsupported manifest header"));
        }
        let lines: Vec<&str> = lines.collect();
        #[cfg(feature = "fast")]
        let lines = rayon::iter::IntoParallelIterator::into_par_iter(lines);
        #[cfg(not(feature = "fast"))]
        let lines = lines.into_iter();
        #[cfg(feature = "fast")]
        use rayon::iter::ParallelIterator;
        lines
            .map(|line| load_entry(&dir, &path, line))
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Writes a new immutable snapshot, then points `current` at it.
    /// The previous snapshot is kept; older ones are removed.
    #[cfg(feature = "remote")]
    pub(crate) fn save(&self, entries: &[Stored]) -> Result<(), StorageError> {
        let snapshots = self.dir.join("snapshots");
        fs::create_dir_all(&snapshots).map_err(io("create", &snapshots))?;
        let next = self.numbers(&snapshots)?.into_iter().max().unwrap_or(0) + 1;
        let dir = snapshots.join(format!("s{next}"));
        fs::create_dir(&dir).map_err(io("create", &dir))?;

        for entry in entries {
            let path = dir.join(format!("{}.txt", entry.dataset.info().id));
            atomic::write(&path, entry.dataset.to_text().as_bytes())?;
        }
        write_manifest(&dir, entries)?;

        let previous = self.current().unwrap_or_default();
        atomic::write(&self.dir.join("current"), format!("s{next}").as_bytes())?;

        // Cleanup is best effort: the new snapshot is already committed.
        for old in self.numbers(&snapshots).unwrap_or_default() {
            let name = format!("s{old}");
            if old != next && Some(&name) != previous.as_ref() {
                let _ = fs::remove_dir_all(snapshots.join(name));
            }
        }
        Ok(())
    }

    /// Records new `updated` times for the active snapshot, whose lists did not change.
    #[cfg(feature = "remote")]
    pub(crate) fn touch(&self, entries: &[Stored]) -> Result<(), StorageError> {
        match self.current()? {
            Some(name) => write_manifest(&self.dir.join("snapshots").join(name), entries),
            None => Ok(()),
        }
    }

    #[cfg(feature = "remote")]
    fn numbers(&self, snapshots: &Path) -> Result<Vec<u64>, StorageError> {
        let mut found = Vec::new();
        for entry in fs::read_dir(snapshots).map_err(io("list", snapshots))? {
            let entry = entry.map_err(io("list", snapshots))?;
            found.extend(entry.file_name().to_str().and_then(number));
        }
        Ok(found)
    }
}

/// One line per database: id, category, record count, revision, update time.
#[cfg(feature = "remote")]
fn write_manifest(dir: &Path, entries: &[Stored]) -> Result<(), StorageError> {
    let mut manifest = format!("{HEADER}\n");
    for entry in entries {
        let info = entry.dataset.info();
        let revision = entry
            .revision
            .as_deref()
            .filter(|r| !r.contains(['\t', '\r', '\n']))
            .unwrap_or_default();
        let updated = entry.updated.duration_since(UNIX_EPOCH).unwrap_or_default();
        manifest.push_str(&format!(
            "{}\t{}\t{}\t{revision}\t{}\n",
            info.id,
            info.category.as_str(),
            entry.dataset.networks().len(),
            updated.as_secs(),
        ));
    }
    atomic::write(&dir.join("manifest"), manifest.as_bytes())
}

fn number(name: &str) -> Option<u64> {
    name.strip_prefix('s')?.parse().ok()
}

fn corrupt(path: &Path, reason: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn load_entry(dir: &Path, manifest: &Path, line: &str) -> Result<Stored, StorageError> {
    let mut fields = line.split('\t');
    let (Some(id), Some(category), Some(count), Some(revision)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(corrupt(manifest, "malformed entry"));
    };
    let category =
        Category::parse(category).ok_or_else(|| corrupt(manifest, "unknown category"))?;
    // Validating the id also prevents path traversal below.
    let info = DatabaseInfo::new(id, category).map_err(|e| corrupt(manifest, e.to_string()))?;
    let path = dir.join(format!("{id}.txt"));
    let dataset = Dataset::from_file(info, &path).map_err(|e| corrupt(&path, e.to_string()))?;
    if count.parse() != Ok(dataset.networks().len()) {
        return Err(corrupt(&path, "record count differs from manifest"));
    }
    // Caches from before the time was recorded: use the age of the file.
    let updated = match fields.next() {
        Some(seconds) => seconds
            .parse()
            .ok()
            .and_then(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
            .ok_or_else(|| corrupt(manifest, "bad update time"))?,
        None => fs::metadata(&path)
            .and_then(|m| m.modified())
            .map_err(io("read", &path))?,
    };
    Ok(Stored {
        dataset,
        updated,
        revision: Some(revision.to_owned()).filter(|r| !r.is_empty()),
    })
}
