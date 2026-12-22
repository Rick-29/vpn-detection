mod atomic;
#[cfg(feature = "remote")]
mod lock;
mod store;

#[cfg(feature = "remote")]
pub(crate) use lock::Lock;
pub(crate) use store::{Store, Stored};
