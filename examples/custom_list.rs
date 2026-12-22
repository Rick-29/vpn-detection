//! `cargo run --example custom_list`
//! Your own lists, fully offline.

use vpn_detection::{Category, DatabaseInfo, Dataset, Source, VpnDetector};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let list = |id, category, text| -> Result<Source, vpn_detection::DatabaseError> {
        let info = DatabaseInfo::new(id, category)?;
        Ok(Source::Memory(Dataset::parse(info, text)?))
    };
    let builder = VpnDetector::builder()
        .source(list(
            "my-vpns",
            Category::Vpn,
            "198.51.100.0/24 # office VPN\n2001:db8:1::5",
        )?)
        .source(list("my-servers", Category::Datacenter, "192.0.2.0/24")?);
    #[cfg(feature = "remote")]
    let builder = builder.without_default_databases();
    let detector = builder.build_local()?;

    // Lists can also be added while running; `Source::file` reads one from disk.
    detector.add_database(list("my-dns", Category::Dns, "192.0.2.53")?)?;

    for ip in [
        "198.51.100.7",
        "192.0.2.10",
        "192.0.2.53",
        "2001:db8:1::99",
        "203.0.113.5",
    ] {
        let result = detector.check_str(ip)?;
        println!("{ip:<16} {:<20} {}", result.kind, result.verdict);
    }
    Ok(())
}
