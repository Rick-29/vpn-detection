mod index;
mod info;
mod normalize;
mod parser;
#[cfg(feature = "fast")]
mod table;

pub(crate) use index::{Categories, Index};
pub use info::{IpFormat, IpInfo, IpScope};
pub(crate) use normalize::{normalize, normalize_network};
pub use parser::ListFormat;
#[cfg(feature = "online")]
pub(crate) use parser::parse_network;
pub(crate) use parser::{entries, parse, parse_ip};
#[cfg(feature = "fast")]
pub(crate) use table::Table;
