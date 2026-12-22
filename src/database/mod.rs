mod category;
mod dataset;
#[cfg(feature = "remote")]
mod defaults;
#[cfg(feature = "remote")]
mod http;
pub(crate) mod resolvers;
mod source;
mod status;
#[cfg(feature = "remote")]
mod traits;

pub use category::Category;
pub use dataset::{DatabaseInfo, Dataset};
#[cfg(feature = "remote")]
pub use defaults::default_databases;
#[cfg(feature = "remote")]
pub use http::HttpSource;
#[cfg(feature = "remote")]
pub(crate) use http::blocking;
#[cfg(feature = "online")]
pub(crate) use http::client;
pub use source::Source;
pub use status::DatabaseStatus;
#[cfg(feature = "remote")]
pub use traits::{Fetched, VpnDatabase};
