use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
#[cfg(feature = "fast")]
use rayon::prelude::*;

use ip_network::IpNetwork;

use crate::assessment::{is_hosting, judge};
use crate::builder::Config;
use crate::network::{entries, normalize, parse_ip};
use crate::snapshot::Snapshot;
use crate::{
    AsnInfo, Assessment, Category, DatabaseError, DatabaseStatus, Error, Evidence, IpKind, Source,
    VpnDetectorBuilder,
};

/// Below these sizes, starting threads costs more than it saves.
#[cfg(feature = "fast")]
const PARALLEL_KINDS: usize = 16_384;
#[cfg(feature = "fast")]
const PARALLEL_CHECKS: usize = 2_048;

/// Evidence id for addresses announced by a hosting company.
const HOSTING_ASN: &str = "hosting-asn";

/// The entry point. Cheap to clone; clones share the same data.
#[derive(Clone)]
pub struct VpnDetector {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) snapshot: ArcSwap<Snapshot>,
    /// Local sources added by the user. Also serializes snapshot rebuilds.
    pub(crate) sources: Mutex<Vec<Source>>,
}

/// Runs a rebuild on two threads. On all cores it would finish slightly sooner, but
/// lookups that are going on meanwhile would have to wait for a free core.
pub(crate) fn in_background<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    #[cfg(feature = "fast")]
    if let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(2).build() {
        return pool.install(work);
    }
    work()
}

impl VpnDetector {
    pub fn builder() -> VpnDetectorBuilder {
        VpnDetectorBuilder::default()
    }

    /// Loads the cached databases, downloading the defaults only if there are none.
    #[cfg(feature = "remote")]
    pub async fn new() -> Result<Self, Error> {
        Self::builder().build().await
    }

    /// What kind of address this is. Local, and allocation free unless an ASN database
    /// is set. Unlike [`Self::check`], a failing ASN lookup is ignored.
    pub fn kind(&self, ip: IpAddr) -> IpKind {
        self.kind_in(&self.inner.snapshot.load(), ip)
    }

    /// [`Self::kind`] for many addresses against one consistent snapshot, in input order.
    /// The quickest way through a large list; multithreaded with the feature `fast`.
    pub fn kinds(&self, ips: &[IpAddr]) -> Vec<IpKind> {
        let snapshot = self.inner.snapshot.load();
        #[cfg(feature = "fast")]
        if ips.len() >= PARALLEL_KINDS {
            return ips
                .par_iter()
                .with_min_len(PARALLEL_KINDS / 4)
                .map(|ip| self.kind_in(&snapshot, *ip))
                .collect();
        }
        ips.iter().map(|ip| self.kind_in(&snapshot, *ip)).collect()
    }

    fn kind_in(&self, snapshot: &Snapshot, ip: IpAddr) -> IpKind {
        let ip = normalize(ip);
        let kind = snapshot.kind(ip);
        if let (IpKind::Normal | IpKind::Unknown, Some(lookup)) = (kind, &self.inner.config.asn)
            && let Ok(Some(asn)) = lookup.lookup(ip)
            && self.hosts(&asn)
        {
            return IpKind::Datacenter;
        }
        kind
    }

    fn hosts(&self, asn: &AsnInfo) -> bool {
        is_hosting(asn.number) || self.inner.config.hosting_asns.contains(&asn.number)
    }

    /// `true` for VPN, Tor, proxy **and hosting/datacenter** addresses.
    pub fn is_vpn(&self, ip: IpAddr) -> bool {
        matches!(
            self.kind(ip),
            IpKind::Vpn | IpKind::Tor | IpKind::Proxy | IpKind::Datacenter
        )
    }

    /// `true` only for hosting/datacenter addresses that are nothing more specific.
    pub fn is_datacenter(&self, ip: IpAddr) -> bool {
        self.kind(ip) == IpKind::Datacenter
    }

    /// `true` for public DNS resolvers such as `1.1.1.1`.
    pub fn is_dns(&self, ip: IpAddr) -> bool {
        self.kind(ip) == IpKind::Dns
    }

    /// `true` for privacy relays such as iCloud Private Relay: ordinary users whose
    /// address is hidden. [`Self::is_vpn`] and [`Self::is_user`] are `false` for them.
    pub fn is_relay(&self, ip: IpAddr) -> bool {
        self.kind(ip) == IpKind::PrivateRelay
    }

    /// `true` if nothing matched and there is data to match against.
    /// `false` for [`IpKind::Unknown`].
    pub fn is_user(&self, ip: IpAddr) -> bool {
        self.kind(ip) == IpKind::Normal
    }

    /// Full local assessment of one address.
    pub fn check(&self, ip: IpAddr) -> Result<Assessment, Error> {
        self.assess(&self.inner.snapshot.load(), ip)
    }

    /// Assesses many addresses against one consistent snapshot, in input order.
    /// Multithreaded with the feature `fast`.
    pub fn check_many<I>(&self, ips: I) -> Result<Vec<Assessment>, Error>
    where
        I: IntoIterator<Item = IpAddr>,
    {
        let snapshot = self.inner.snapshot.load();
        #[cfg(feature = "fast")]
        let ips = {
            let ips: Vec<IpAddr> = ips.into_iter().collect();
            if ips.len() >= PARALLEL_CHECKS {
                return ips
                    .par_iter()
                    .with_min_len(PARALLEL_CHECKS / 4)
                    .map(|ip| self.assess(&snapshot, *ip))
                    .collect();
            }
            ips
        };
        ips.into_iter()
            .map(|ip| self.assess(&snapshot, ip))
            .collect()
    }

    /// Like [`Self::check`], for text input.
    pub fn check_str(&self, ip: &str) -> Result<Assessment, Error> {
        self.check(parse_ip(ip)?)
    }

    fn assess(&self, snapshot: &Snapshot, ip: IpAddr) -> Result<Assessment, Error> {
        let ip = normalize(ip);
        let mut evidence = snapshot.evidence(ip);
        let asn = match &self.inner.config.asn {
            Some(lookup) => lookup.lookup(ip)?,
            None => None,
        };
        if asn.as_ref().is_some_and(|asn| self.hosts(asn)) {
            evidence.push(Evidence {
                database: HOSTING_ASN.into(),
                category: Category::Datacenter,
                network: IpNetwork::from(ip),
                nearby: false,
            });
        }
        let coverage = snapshot.coverage_now(ip);
        let (verdict, score) = judge(&evidence, coverage);
        let kind = IpKind::of(
            // The neighbour of a listed server is itself only known to be hosted.
            |category| {
                evidence.iter().any(|e| {
                    category
                        == if e.nearby {
                            Category::Datacenter
                        } else {
                            e.category
                        }
                })
            },
            coverage.any,
        );
        Ok(Assessment {
            ip,
            verdict,
            kind,
            score,
            evidence,
            asn,
            stale: coverage.stale,
        })
    }

    /// Adds a custom local database. It takes effect immediately.
    pub fn add_database(&self, source: Source) -> Result<(), Error> {
        self.add_databases([source])
    }

    /// Adds several databases with a single index rebuild. All or nothing.
    pub fn add_databases(&self, added: impl IntoIterator<Item = Source>) -> Result<(), Error> {
        let mut sources = self.lock_sources();
        let mut next = sources.clone();
        next.extend(added);
        let snapshot = self.build_snapshot(&next)?;
        *sources = next;
        self.publish(snapshot);
        Ok(())
    }

    /// Re-reads the cache and every custom file, e.g. after another process updated them.
    pub fn reload(&self) -> Result<(), Error> {
        let sources = self.lock_sources();
        let snapshot = self.build_snapshot(&sources)?;
        self.publish(snapshot);
        Ok(())
    }

    /// Swaps the new data in. Lookups never wait for this.
    pub(crate) fn publish(&self, snapshot: Snapshot) {
        let old = self.inner.snapshot.swap(Arc::new(snapshot));
        // Whoever lets go last frees the old data, which takes milliseconds. Lookups finish
        // within microseconds, so wait for them to make sure that it is not one of them.
        for _ in 0..200 {
            if Arc::strong_count(&old) == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn build_snapshot(&self, sources: &[Source]) -> Result<Snapshot, Error> {
        let config = &self.inner.config;
        in_background(|| Snapshot::build(&config.downloaded()?, sources, config.max_age))
    }

    pub(crate) fn lock_sources(&self) -> std::sync::MutexGuard<'_, Vec<Source>> {
        // The list is only replaced after a successful build, so it is valid even if poisoned.
        self.inner
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Ids of the loaded databases.
    pub fn databases(&self) -> Vec<String> {
        self.inner.snapshot.load().ids()
    }

    /// The loaded databases with their size and age.
    pub fn database_status(&self) -> Vec<DatabaseStatus> {
        self.inner.snapshot.load().status()
    }

    /// Reads a file of IPs (one per line, `#` or `;` comments) and assesses each.
    pub fn check_file(&self, path: impl AsRef<Path>) -> Result<Vec<Assessment>, Error> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| DatabaseError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let ips = entries(&text)
            .map(|(_, ip)| parse_ip(ip))
            .collect::<Result<Vec<_>, _>>()?;
        self.check_many(ips)
    }

    /// [`Self::check_file`] for several files; results are grouped per file.
    pub fn check_files<P: AsRef<Path>>(
        &self,
        paths: impl IntoIterator<Item = P>,
    ) -> Result<Vec<Vec<Assessment>>, Error> {
        paths.into_iter().map(|p| self.check_file(p)).collect()
    }
}
