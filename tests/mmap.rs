//! Needs a real database: set `ASN_MMDB` to an ASN `.mmdb` and run with `--ignored`.

#![cfg(feature = "mmap")]
#![allow(clippy::unwrap_used)]

use vpn_detection::{AsnLookup, MaxMindAsn};

#[test]
#[ignore = "needs ASN_MMDB"]
fn mapped_and_in_memory_readers_agree() {
    let path = std::env::var("ASN_MMDB").unwrap();
    let owned = MaxMindAsn::open(&path).unwrap();
    // SAFETY: nothing modifies the test database while this test runs.
    #[allow(unsafe_code)]
    let mapped = unsafe { MaxMindAsn::open_mmap(&path) }.unwrap();
    let ip = "1.128.0.1".parse().unwrap();
    let found = mapped.lookup(ip).unwrap();
    assert!(found.is_some());
    assert_eq!(found, owned.lookup(ip).unwrap());
}
