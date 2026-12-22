use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ip_network::IpNetwork;

use crate::assessment::Coverage;
use crate::database::resolvers;
use crate::network::{Categories, Index};
use crate::storage::Stored;
use crate::{
    Category, DatabaseError, DatabaseStatus, Dataset, Error, Evidence, IpKind, IpScope, Source,
};

type Record = (IpNetwork, Category, usize);

/// Immutable index. Rebuilt off to the side and swapped in whole.
pub(crate) struct Snapshot {
    databases: Vec<DatabaseStatus>,
    /// Their ids, in the same order.
    names: Vec<Arc<str>>,
    index: Index,
    ipv4: Family,
    ipv6: Family,
    /// Shortcut for [`Self::kind`]; always agrees with [`Self::kind_from_index`].
    #[cfg(feature = "fast")]
    table: Option<crate::network::Table>,
}

/// What is loaded for one address family.
#[derive(Default)]
struct Family {
    present: Categories,
    vpn: Freshness,
    datacenter: Freshness,
}

/// Age of a category, by its most recently confirmed database.
#[derive(Default, Clone, Copy)]
enum Freshness {
    #[default]
    NoData,
    Until(SystemTime),
    /// Local data is the caller's responsibility.
    Always,
}

impl Freshness {
    fn add(&mut self, until: Option<SystemTime>) {
        *self = match (*self, until) {
            (Self::Always, _) | (_, None) => Self::Always,
            (Self::Until(old), Some(new)) => Self::Until(old.max(new)),
            (Self::NoData, Some(new)) => Self::Until(new),
        };
    }

    fn expired(self, now: SystemTime) -> bool {
        matches!(self, Self::Until(until) if now > until)
    }
}

impl Family {
    fn add(&mut self, category: Category, until: Option<SystemTime>) {
        self.present.insert(category);
        match category {
            Category::Vpn => self.vpn.add(until),
            Category::Datacenter => self.datacenter.add(until),
            _ => {}
        }
    }
}

impl Snapshot {
    pub(crate) fn build(
        downloaded: &[Stored],
        sources: &[Source],
        max_age: Duration,
    ) -> Result<Self, Error> {
        let mut snapshot = Self {
            databases: Vec::new(),
            names: Vec::new(),
            index: Index::build(Vec::new()),
            ipv4: Family::default(),
            ipv6: Family::default(),
            #[cfg(feature = "fast")]
            table: None,
        };
        let mut records = Vec::new();
        let mut ids = HashSet::new();
        for stored in downloaded {
            // `None` (never expires) if `max_age` is too large to add.
            let until = stored.updated.checked_add(max_age);
            snapshot.add(&stored.dataset, &mut ids, &mut records, until)?;
            if let Some(status) = snapshot.databases.last_mut() {
                status.updated = Some(stored.updated);
            }
        }
        for source in sources {
            // Reject a clashing id before reading the file.
            if ids.contains(&source.info().id) {
                return Err(DatabaseError::DuplicateId(source.info().id.clone()).into());
            }
            snapshot.add(&source.load()?, &mut ids, &mut records, None)?;
        }
        snapshot.index = Index::build(records);
        #[cfg(feature = "fast")]
        {
            snapshot.table = Some(snapshot.table());
        }
        Ok(snapshot)
    }

    fn add(
        &mut self,
        dataset: &Dataset,
        ids: &mut HashSet<String>,
        records: &mut Vec<Record>,
        until: Option<SystemTime>,
    ) -> Result<(), DatabaseError> {
        let info = dataset.info();
        if !ids.insert(info.id.clone()) {
            return Err(DatabaseError::DuplicateId(info.id.clone()));
        }
        let position = self.databases.len();
        self.names.push(info.id.as_str().into());
        self.databases.push(DatabaseStatus {
            info: info.clone(),
            records: dataset.networks().len(),
            updated: None,
        });
        let networks = dataset.networks();
        records.extend(networks.iter().map(|n| (*n, info.category, position)));
        if networks.iter().any(IpNetwork::is_ipv4) {
            self.ipv4.add(info.category, until);
        }
        if networks.iter().any(IpNetwork::is_ipv6) {
            self.ipv6.add(info.category, until);
        }
        Ok(())
    }

    #[cfg(feature = "fast")]
    fn table(&self) -> crate::network::Table {
        let listed = self.index.ipv4_prefixes().into_iter();
        // Resolvers are single addresses, so their blocks are mixed.
        let resolvers = resolvers::V4.into_iter().map(|ip| (ip, 32, IpKind::Dns));
        crate::network::Table::build(
            listed
                .map(|(ip, length, found)| {
                    (
                        ip,
                        length,
                        IpKind::of(|category| found.contains(category), true),
                    )
                })
                .chain(resolvers),
            |ip| IpKind::of(|_| false, self.coverage(ip).any),
        )
    }

    pub(crate) fn kind(&self, ip: IpAddr) -> IpKind {
        #[cfg(feature = "fast")]
        if let (IpAddr::V4(v4), Some(table)) = (ip, &self.table)
            && let Some(kind) = table.get(v4)
        {
            return kind;
        }
        self.kind_from_index(ip)
    }

    fn kind_from_index(&self, ip: IpAddr) -> IpKind {
        let mut found = self.index.categories(ip);
        if resolvers::is_public_resolver(ip) {
            found.insert(Category::Dns);
        }
        if !self.index.nearby(ip).is_empty() {
            found.insert(Category::Datacenter);
        }
        IpKind::of(|category| found.contains(category), self.coverage(ip).any)
    }

    /// Grouped by category, in the order of [`Category::ALL`].
    pub(crate) fn evidence(&self, ip: IpAddr) -> Vec<Evidence> {
        let evidence = |(network, position): (IpNetwork, usize), nearby| {
            let info = &self.databases.get(position)?.info;
            Some(Evidence {
                database: Arc::clone(self.names.get(position)?),
                category: info.category,
                network,
                nearby,
            })
        };
        let mut found: Vec<Evidence> = self
            .index
            .matches(ip)
            .filter_map(|m| evidence(m, false))
            .collect();
        let direct = found.len();
        for near in self.index.nearby(ip) {
            if let Some(near) = evidence(*near, true)
                // A database that lists the address itself needs no second mention.
                && !found.iter().take(direct).any(|e| e.database == near.database)
            {
                found.push(near);
            }
        }
        if resolvers::is_public_resolver(ip) {
            found.push(Evidence {
                database: resolvers::ID.into(),
                category: Category::Dns,
                network: IpNetwork::from(ip),
                nearby: false,
            });
        }
        found.sort_by_key(|e| e.category as u8);
        found
    }

    pub(crate) fn coverage(&self, ip: IpAddr) -> Coverage {
        // Public lists say nothing about non-routable addresses. Documentation ranges
        // never appear in real traffic; they are looked up so examples and tests work.
        if !matches!(IpScope::of(ip), IpScope::Public | IpScope::Documentation) {
            return Coverage::default();
        }
        let family = if ip.is_ipv4() { &self.ipv4 } else { &self.ipv6 };
        let present = family.present;
        Coverage {
            vpn: present.contains(Category::Vpn),
            datacenter: present.contains(Category::Datacenter),
            any: Category::ALL
                .into_iter()
                .any(|c| !matches!(c, Category::Dns | Category::Relay) && present.contains(c)),
            stale: false,
        }
    }

    /// [`Self::coverage`] including the age of the data, which needs the clock.
    pub(crate) fn coverage_now(&self, ip: IpAddr) -> Coverage {
        let family = if ip.is_ipv4() { &self.ipv4 } else { &self.ipv6 };
        let now = SystemTime::now();
        let mut coverage = self.coverage(ip);
        coverage.stale =
            coverage.any && (family.vpn.expired(now) || family.datacenter.expired(now));
        coverage
    }

    pub(crate) fn ids(&self) -> Vec<String> {
        self.databases.iter().map(|d| d.info.id.clone()).collect()
    }

    pub(crate) fn status(&self) -> Vec<DatabaseStatus> {
        self.databases.clone()
    }
}
