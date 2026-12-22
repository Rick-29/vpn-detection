use std::collections::HashMap;
use std::net::IpAddr;

use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;

use crate::Category;

/// A set of categories, one bit each.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Categories(u8);

impl Categories {
    pub(crate) fn insert(&mut self, category: Category) {
        self.0 |= 1 << category as u8;
    }

    pub(crate) fn contains(self, category: Category) -> bool {
        self.0 & (1 << category as u8) != 0
    }
}

struct Entry {
    /// Categories of this prefix **and of every broader prefix around it**, so a
    /// single longest-prefix match answers for all of them.
    categories: Categories,
    /// Databases (by position) that list exactly this prefix.
    databases: Vec<usize>,
}

/// Prefix index over all databases.
pub(crate) struct Index {
    table: IpNetworkTable<Entry>,
    /// By `/64`: VPN, Tor and proxy entries narrower than that, one per database.
    /// A server normally owns its whole `/64` but only one address gets listed.
    nearby: HashMap<u64, Vec<(IpNetwork, usize)>>,
}

/// The `/64` an address is in.
fn block(ip: IpAddr) -> Option<u64> {
    match ip {
        IpAddr::V6(v6) => Some((v6.to_bits() >> 64) as u64),
        IpAddr::V4(_) => None,
    }
}

impl Index {
    pub(crate) fn build(mut records: Vec<(IpNetwork, Category, usize)>) -> Self {
        // Broad prefixes first: narrower ones inherit their categories.
        records.sort_by_key(|(network, ..)| network.netmask());
        let mut table: IpNetworkTable<Entry> = IpNetworkTable::new();
        let mut nearby: HashMap<u64, Vec<(IpNetwork, usize)>> = HashMap::new();
        for (network, category, database) in records {
            if let Some(block) = block(network.network_address())
                && network.netmask() > 64
                && matches!(category, Category::Vpn | Category::Tor | Category::Proxy)
            {
                let listed = nearby.entry(block).or_default();
                if !listed.iter().any(|(_, d)| *d == database) {
                    listed.push((network, database));
                }
            }
            if let Some(entry) = table.exact_match_mut(network) {
                entry.categories.insert(category);
                if !entry.databases.contains(&database) {
                    entry.databases.push(database);
                }
                continue;
            }
            let mut categories = table
                .longest_match(network.network_address())
                .map(|(_, entry)| entry.categories)
                .unwrap_or_default();
            categories.insert(category);
            table.insert(
                network,
                Entry {
                    categories,
                    databases: vec![database],
                },
            );
        }
        Self { table, nearby }
    }

    /// IPv4 prefixes with their (inherited) categories, broad ones first.
    #[cfg(feature = "fast")]
    pub(crate) fn ipv4_prefixes(&self) -> Vec<(std::net::Ipv4Addr, u8, Categories)> {
        let mut prefixes: Vec<_> = self
            .table
            .iter_ipv4()
            .map(|(n, entry)| (n.network_address(), n.netmask(), entry.categories))
            .collect();
        prefixes.sort_by_key(|(_, length, _)| *length);
        prefixes
    }

    /// Every category that lists `ip`.
    pub(crate) fn categories(&self, ip: IpAddr) -> Categories {
        self.table
            .longest_match(ip)
            .map(|(_, entry)| entry.categories)
            .unwrap_or_default()
    }

    /// Listed servers in the same IPv6 `/64` as `ip`.
    pub(crate) fn nearby(&self, ip: IpAddr) -> &[(IpNetwork, usize)] {
        block(ip)
            .and_then(|block| self.nearby.get(&block))
            .map_or(&[], Vec::as_slice)
    }

    /// Every `(prefix, database)` covering `ip`, including broader overlapping ones.
    pub(crate) fn matches(&self, ip: IpAddr) -> impl Iterator<Item = (IpNetwork, usize)> + '_ {
        self.table
            .matches(ip)
            .flat_map(|(network, entry)| entry.databases.iter().map(move |id| (network, *id)))
    }
}
