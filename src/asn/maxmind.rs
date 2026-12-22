use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Reader, geoip2};

use crate::{AsnError, AsnInfo, AsnLookup};

enum Backing {
    Owned(Reader<Vec<u8>>),
    #[cfg(feature = "mmap")]
    Mapped(Reader<maxminddb::Mmap>),
}

/// GeoLite2-ASN (or compatible) `.mmdb` database.
pub struct MaxMindAsn {
    backing: Backing,
}

impl MaxMindAsn {
    /// Reads the whole file into memory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AsnError> {
        let path = path.as_ref();
        let reader = Reader::open_readfile(path).map_err(|e| open_error(path, e))?;
        Ok(Self {
            backing: Backing::Owned(reader),
        })
    }

    /// Memory maps the file instead of copying it: faster to open and shared
    /// between processes.
    ///
    /// # Safety
    ///
    /// The bytes behind `path` must not change for as long as the returned value
    /// lives. Modifying or truncating the file in place, from this or any other
    /// process, is undefined behaviour and can crash the program.
    ///
    /// To update the database, write the new version to a **different** file and
    /// open that; do not overwrite this one. The library cannot enforce this,
    /// so the caller has to guarantee it. Use [`Self::open`] if you cannot.
    #[cfg(feature = "mmap")]
    #[allow(unsafe_code)]
    pub unsafe fn open_mmap(path: impl AsRef<Path>) -> Result<Self, AsnError> {
        let path = path.as_ref();
        // SAFETY: `open_mmap` requires the file to stay unmodified while mapped.
        // Our caller guarantees that (see `# Safety` above), and the mapping is
        // owned by the reader, so it cannot outlive the returned value.
        let reader = unsafe { Reader::open_mmap(path) }.map_err(|e| open_error(path, e))?;
        Ok(Self {
            backing: Backing::Mapped(reader),
        })
    }
}

fn open_error(path: &Path, error: maxminddb::MaxMindDbError) -> AsnError {
    AsnError::Open {
        path: path.to_path_buf(),
        source: Box::new(error),
    }
}

fn read<S: AsRef<[u8]>>(reader: &Reader<S>, ip: IpAddr) -> Result<Option<AsnInfo>, AsnError> {
    let failed = |e: maxminddb::MaxMindDbError| AsnError::Lookup(Box::new(e));
    let record = reader
        .lookup(ip)
        .map_err(failed)?
        .decode::<geoip2::Asn>()
        .map_err(failed)?;
    Ok(record.and_then(|r| {
        Some(AsnInfo {
            number: r.autonomous_system_number?,
            organization: r.autonomous_system_organization.map(str::to_owned),
        })
    }))
}

impl AsnLookup for MaxMindAsn {
    fn lookup(&self, ip: IpAddr) -> Result<Option<AsnInfo>, AsnError> {
        match &self.backing {
            Backing::Owned(reader) => read(reader, ip),
            #[cfg(feature = "mmap")]
            Backing::Mapped(reader) => read(reader, ip),
        }
    }
}
