//! `cargo run --features investigate --example investigate -- <ip>`
//! Public records. The address is sent to rdap.org, the Tor Project and your DNS server.

use vpn_detection::Investigator;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ip = std::env::args()
        .nth(1)
        .ok_or("usage: investigate <ip>")?
        .parse()?;
    let investigator = Investigator::new()?;

    println!("hostname: {:?}", investigator.hostname(ip).await);
    match investigator.registration(ip).await {
        Ok(found) => println!("{found:#?}"),
        Err(error) => println!("registry: {error}"),
    }

    let relays = investigator.tor_relays(ip).await?;
    println!("Tor relays on this address: {}", relays.len());
    if let Some(relay) = relays.first() {
        println!("{relay:#?}");
        let family = investigator.tor_family(relay).await?;
        println!("relays by the same operator: {}", family.len());
    }

    println!("route:");
    let hop = |hop: vpn_detection::Hop| {
        let address = hop
            .address
            .map_or("no answer".to_owned(), |a| a.to_string());
        println!(
            "{:>3}  {address}  {:?}",
            hop.number,
            hop.rtt.unwrap_or_default()
        );
    };
    investigator.trace_route(ip, hop).await?;
    Ok(())
}
