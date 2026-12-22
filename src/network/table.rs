use std::net::{IpAddr, Ipv4Addr};

use rayon::prelude::*;

use crate::IpKind;

const BLOCKS: usize = 1 << 24;

/// The kind of every IPv4 `/24`, so that a lookup is a single memory read.
/// `None`: the block is mixed, ask the prefix index. Takes 16 MiB.
pub(crate) struct Table {
    kinds: Vec<Option<IpKind>>,
}

fn block(ip: Ipv4Addr) -> usize {
    (ip.to_bits() >> 8) as usize
}

impl Table {
    /// `prefixes` are IPv4 `(address, length, kind)`, broad ones first. `unlisted` gives the
    /// kind of an address that nothing lists and must be the same for a whole `/24`.
    pub(crate) fn build(
        prefixes: impl Iterator<Item = (Ipv4Addr, u8, IpKind)>,
        unlisted: impl Fn(IpAddr) -> IpKind + Sync,
    ) -> Self {
        let mut kinds: Vec<Option<IpKind>> = (0..BLOCKS as u32)
            .into_par_iter()
            .with_min_len(1 << 16)
            .map(|block| Some(unlisted(Ipv4Addr::from_bits(block << 8).into())))
            .collect();
        for (address, length, kind) in prefixes {
            let first = block(address);
            let (count, value) = match length {
                0..=24 => (1 << (24 - length), Some(kind)),
                _ => (1, None),
            };
            if let Some(range) = kinds.get_mut(first..first + count) {
                range.fill(value);
            }
        }
        Self { kinds }
    }

    pub(crate) fn get(&self, ip: Ipv4Addr) -> Option<IpKind> {
        self.kinds.get(block(ip)).copied().flatten()
    }
}
