use std::sync::Arc;

use ip_network::IpNetwork;

use crate::Category;

/// One database entry that covers the address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Evidence {
    /// Id of the database. Shared, so that results are cheap to create.
    pub database: Arc<str>,
    pub category: Category,
    pub network: IpNetwork,
    /// `true` if `network` does not contain the address, but is in the same IPv6 `/64`.
    /// Usually the same server or operator, so weaker than a direct match.
    pub nearby: bool,
}
