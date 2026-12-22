use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;

use crate::detector::Inner;
use crate::snapshot::Snapshot;
use crate::storage::{Store, Stored};
use crate::{AsnLookup, Error, Source, StorageError, VpnDetector};

const DEFAULT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Resolved settings of a built detector.
pub(crate) struct Config {
    pub(crate) store: Option<Store>,
    pub(crate) asn: Option<Arc<dyn AsnLookup>>,
    pub(crate) hosting_asns: Vec<u32>,
    pub(crate) max_age: Duration,
    #[cfg(feature = "remote")]
    pub(crate) remote: Vec<Arc<dyn crate::VpnDatabase>>,
    /// Ignore cached databases that are not in `remote`.
    #[cfg(feature = "remote")]
    pub(crate) only_remote: bool,
    #[cfg(feature = "remote")]
    pub(crate) offline: bool,
    #[cfg(feature = "remote")]
    pub(crate) strict: bool,
}

impl Config {
    /// The persisted downloads, if a data directory is in use.
    pub(crate) fn downloaded(&self) -> Result<Vec<Stored>, StorageError> {
        let Some(store) = &self.store else {
            return Ok(Vec::new());
        };
        #[cfg_attr(not(feature = "remote"), allow(unused_mut))]
        let mut stored = store.load()?.unwrap_or_default();
        #[cfg(feature = "remote")]
        if self.only_remote {
            let wanted: Vec<String> = self.remote.iter().map(|d| d.info().id).collect();
            stored.retain(|s| wanted.contains(&s.dataset.info().id));
        }
        Ok(stored)
    }
}

/// Configures a [`VpnDetector`].
///
/// * [`Self::build_local`]: sync, never touches the network.
/// * [`Self::build`] (feature `remote`): also downloads on first run.
#[derive(Default)]
pub struct VpnDetectorBuilder {
    data_dir: Option<PathBuf>,
    sources: Vec<Source>,
    asn: Option<Arc<dyn AsnLookup>>,
    hosting_asns: Vec<u32>,
    max_age: Option<Duration>,
    #[cfg(feature = "remote")]
    remote: Vec<Arc<dyn crate::VpnDatabase>>,
    #[cfg(feature = "remote")]
    no_defaults: bool,
    #[cfg(feature = "remote")]
    offline: bool,
    #[cfg(feature = "remote")]
    strict: bool,
}

impl VpnDetectorBuilder {
    /// Where downloads are cached. Defaults to the platform data directory.
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Adds a local database (file or in memory).
    pub fn source(mut self, source: Source) -> Self {
        self.sources.push(source);
        self
    }

    pub fn sources(mut self, sources: impl IntoIterator<Item = Source>) -> Self {
        self.sources.extend(sources);
        self
    }

    /// Looks up the network owner. Addresses of known hosting companies then count as
    /// datacenter even if no list has them.
    pub fn asn(mut self, lookup: impl AsnLookup + 'static) -> Self {
        self.asn = Some(Arc::new(lookup));
        self
    }

    /// More AS numbers to treat as hosting, on top of the built-in ones. Needs [`Self::asn`].
    pub fn hosting_asns(mut self, numbers: impl IntoIterator<Item = u32>) -> Self {
        self.hosting_asns.extend(numbers);
        self
    }

    /// Downloads not confirmed for this long (default 30 days) are marked `stale`, and
    /// a clean result is then only "probably not VPN".
    pub fn max_age(mut self, age: Duration) -> Self {
        self.max_age = Some(age);
        self
    }

    /// Adds a downloadable database.
    #[cfg(feature = "remote")]
    pub fn remote(mut self, database: impl crate::VpnDatabase + 'static) -> Self {
        self.remote.push(Arc::new(database));
        self
    }

    /// Use only the databases you add, not the built-in feeds.
    #[cfg(feature = "remote")]
    pub fn without_default_databases(mut self) -> Self {
        self.no_defaults = true;
        self
    }

    /// Never access the network, neither on build nor on update.
    #[cfg(feature = "remote")]
    pub fn offline(mut self) -> Self {
        self.offline = true;
        self
    }

    /// Make an update fail as a whole if any database fails.
    #[cfg(feature = "remote")]
    pub fn strict(mut self) -> Self {
        self.strict = true;
        self
    }

    /// Loads local sources and, if `data_dir` was set, the cached downloads.
    pub fn build_local(self) -> Result<VpnDetector, Error> {
        let store = self.data_dir.clone().map(Store::new);
        let (detector, _) = self.assemble(store)?;
        if detector.databases().is_empty() {
            return Err(Error::NoData);
        }
        Ok(detector)
    }

    /// Loads the cache; if it is empty and not offline, downloads it first.
    #[cfg(feature = "remote")]
    pub async fn build(self) -> Result<VpnDetector, Error> {
        let dir = match &self.data_dir {
            Some(dir) => dir.clone(),
            None => directories::ProjectDirs::from("", "", "vpn-detection")
                .ok_or(StorageError::NoDataDir)?
                .data_dir()
                .to_path_buf(),
        };
        let (detector, cached) = self.assemble(Some(Store::new(dir)))?;
        let config = &detector.inner.config;
        if !cached && !config.offline && !config.remote.is_empty() {
            let report = detector.update_databases().await?;
            if report.updated.is_empty() {
                return Err(Error::Update(report.failed));
            }
        }
        if detector.databases().is_empty() {
            return Err(Error::NoData);
        }
        Ok(detector)
    }

    /// Also returns whether any cached download was loaded.
    fn assemble(self, store: Option<Store>) -> Result<(VpnDetector, bool), Error> {
        #[cfg(feature = "remote")]
        let remote = {
            let mut remote = if self.no_defaults {
                Vec::new()
            } else {
                crate::default_databases()?
            };
            remote.extend(self.remote);
            let mut ids = std::collections::HashSet::new();
            for info in remote
                .iter()
                .map(|d| d.info())
                .chain(self.sources.iter().map(|s| s.info().clone()))
            {
                if !ids.insert(info.id.clone()) {
                    return Err(crate::DatabaseError::DuplicateId(info.id).into());
                }
            }
            remote
        };
        let config = Config {
            store,
            asn: self.asn,
            hosting_asns: self.hosting_asns,
            max_age: self.max_age.unwrap_or(DEFAULT_MAX_AGE),
            #[cfg(feature = "remote")]
            remote,
            #[cfg(feature = "remote")]
            only_remote: self.no_defaults,
            #[cfg(feature = "remote")]
            offline: self.offline,
            #[cfg(feature = "remote")]
            strict: self.strict,
        };
        let downloaded = config.downloaded()?;
        let snapshot = Snapshot::build(&downloaded, &self.sources, config.max_age)?;
        let detector = VpnDetector {
            inner: Arc::new(Inner {
                config,
                snapshot: ArcSwap::from_pointee(snapshot),
                sources: Mutex::new(self.sources),
            }),
        };
        Ok((detector, !downloaded.is_empty()))
    }
}
