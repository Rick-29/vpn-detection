# vpn-detection

Offline-first Rust library that says how likely an IP address is a VPN.

> **Note:** every IP address in this README (and in the examples and docs) is randomly
> generated for illustration. They are not real addresses and do not belong to any host,
> network or person.

```rust
use vpn_detection::VpnDetector;

let detector = VpnDetector::new().await?;          // cached; downloads on first run only
let result = detector.check_str("47.184.236.91")?; // sync, local
println!("{} ({})", result.verdict, result.score);
let many = detector.check_many(ips)?;              // one consistent snapshot
let from_file = detector.check_file("ips.txt")?;   // or check_files([...])
```

## Command line

```sh
cargo install --path . --features cli

vpn-detection 47.184.236.91              # owner, location, verdict
vpn-detection 47.184.236.91 --offline    # local lists only, sends nothing
vpn-detection 47.184.236.91 --json
vpn-detection --file ips.txt             # one line per address, local lists only
vpn-detection --tui 47.184.236.91        # plus registry entry, Tor relay and route
```

Owner and location come from proxycheck.io (100 lookups a day, more with a key in
`PROXYCHECK_KEY`), so **the addresses you look up are sent there**. The interactive view also
asks rdap.org, the Tor Project and your DNS server. City and coordinates are rough guesses.

A Tor, proxy or VPN chain cannot be followed back: its last server only knows the one before
it and nobody publishes that. The interactive view shows what is public instead: the relay's
operator and its other relays, who registered the address, and the route to it.

In code this is `println!("{}", detector.details(ip, &verifier).await?)`, `details_local(ip)`,
and `Investigator` (feature `investigate`).

## Verdicts

| Verdict | Meaning |
|---|---|
| very likely VPN | on a VPN list (or an online service says VPN) |
| probably VPN | Tor exit, proxy, hosting/datacenter network, or in the same IPv6 `/64` as a listed VPN server |
| probably not VPN | no match, but the data is incomplete or older than `max_age`; or a private relay |
| most likely not VPN | no match, with VPN and datacenter data loaded |
| unknown | private or other non-public address, or no data for this address family |

## Quick checks

```rust
detector.kind(ip);          // PrivateRelay, Vpn, Tor, Proxy, Dns, Datacenter, Normal or Unknown
detector.is_vpn(ip);        // Vpn, Tor, Proxy or Datacenter
detector.is_datacenter(ip); // Datacenter
detector.is_dns(ip);        // Dns
detector.is_relay(ip);      // PrivateRelay (iCloud): a normal user with a hidden address
detector.is_user(ip);       // Normal
```

Each address has one kind, the first match in the order listed above. DNS resolvers
(Cloudflare, Google, Quad9, OpenDNS, AdGuard) are built in; add more with a `Category::Dns`
database.

For many addresses use `detector.kinds(&ips)`, or `check_many` if you need the evidence.

The score ranks results; it is not a measured probability.
No match never proves an address is clean, and lists cannot see residential proxies;
see [below](#residential-proxies).

## About the address itself

```rust
let info: IpInfo = "::ffff:47.184.236.91".parse()?; // or IpInfo::new(ip); no database needed
info.format;        // Ipv4Mapped
info.scope;         // Public (or Private, CarrierNat, Loopback, Multicast, ...)
info.canonical;     // 47.184.236.91, the address the detector looks up
info.embedded_ipv4; // Some(47.184.236.91)
```

| Format | Looks like | Why |
|---|---|---|
| `Ipv4` | `47.184.236.91` | 32 bits, written as four decimal bytes |
| `Ipv6` | `2a04:7e21:5c3b::9f1e` | 128 bits, too long for decimal, so hexadecimal groups; `::` is a run of zeros |
| `Ipv4Mapped` | `::ffff:47.184.236.91` | an IPv4 client on a server socket that listens on IPv6 |
| `Nat64` | `64:ff9b::47.184.236.91` | an IPv4 host behind an IPv6-only network's gateway |
| `SixToFour`, `Teredo` | `2002:...`, `2001:0:...` | old tunnels that carry IPv6 over IPv4 |

IPv4-mapped and NAT64 addresses are checked as the IPv4 address they contain.

## Residential proxies

They use the addresses of ordinary homes, so combine an online service with clues about
the connection itself:

```rust
let signals = ConnectionSignals {
    browser_utc_offset: Some(480),                      // -new Date().getTimezoneOffset()
    connection_rtt: Some(Duration::from_millis(20)),    // TCP round trip, from your server
    browser_rtt: Some(Duration::from_millis(220)),      // smallest WebSocket echo time
    ..Default::default()
};
let result = detector.check_online(ip, &ProxyCheckVerifier::new()?).await?;
result.kind;                                // ResidentialProxy if the service knows it
let risk = result.proxy_risk(&signals);     // or detector.check(ip)?.proxy_risk(&signals)
if risk.level >= RiskLevel::Medium { /* ask for a captcha; risk.reasons says why */ }
```

`VpnDetectionVerifier::new()?.api_key(key)` asks
[VPNDetection](https://vpndetection.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-vpn-detection-rs)
instead. A free key answers its VPN and Tor flags, a paid one residential and other proxies too.

* A browser clock more than 3 hours from local time at the address counts a little:
  roaming phones look the same. The address's timezone comes from the online service, or
  set `ip_utc_offset` from your own GeoIP data.
* A browser that answers much later than the connection does suggests a proxy in between.
  Do not set `connection_rtt` behind a CDN or load balancer. A VPN does not show up here.
* Clues alone never reach `High`. The weights are estimates: log the scores of your own
  traffic before acting on them, and prefer a challenge to a block.

## In a server or firewall

See `examples/firewall.rs`. In short:

* Use `kind(ip)` for every connection: tens of nanoseconds, never waits, independent of the
  size of the lists. Keep `check` (evidence for your log) for the suspicious ones, and avoid
  an ASN database or anything online on that path.
* Share one `VpnDetector`; clones are cheap and use the same data.
* `update_databases()` can run in the same process. Lookups continue on the old data.
* Behind a proxy or load balancer, check the address that *it* reports, and accept that
  header from nobody else.
* Datacenter addresses include webhooks, search engines and monitoring. Check them more
  closely instead of blocking them.

## Databases

Defaults: [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn) (VPN and datacenter),
[Joe12387/open-source-vpn-ip-lists](https://github.com/Joe12387/open-source-vpn-ip-lists) (CC0-1.0),
[Tor exit list](https://check.torproject.org/torbulkexitlist),
[AWS](https://ip-ranges.amazonaws.com/ip-ranges.json) and
[iCloud Private Relay](https://mask-api.icloud.com/egress-ip-ranges.csv). Check their licenses before
redistributing the data.

```rust
let report = detector.update_databases().await?;   // explicit, never automatic

// Your own list on disk (one IP or CIDR per line):
detector.add_database(Source::file(DatabaseInfo::new("office", Category::Vpn)?, "vpn.txt"))?;

// Your own download:
let detector = VpnDetector::builder()
    .remote(HttpSource::github(info, "me/lists", "main", "vpn.txt")?)
    .build()
    .await?;
```

CSV and JSON feeds, such as the lists cloud providers publish:

```rust
HttpSource::new(info, "https://www.gstatic.com/ipranges/cloud.json")?.format(ListFormat::Json)
```

`detector.database_status()` lists every database with its size and age. Downloads not
confirmed for 30 days (`max_age`) mark results as `stale` and make clean results less certain.
That only tells you the download still works, not that its maintainer still updates it.

Implement `VpnDatabase` for other transports or formats.

* A failed download keeps the previous copy and is listed in the report (`strict()` fails instead).
* A newly added remote database is fetched at the next `update_databases()`.
* A damaged cache is an error at startup; delete the data directory to download again.
* `build_local()` never touches the network and works without the `remote` feature.

## Examples

| `cargo run --example ...` | Shows |
|---|---|
| `check -- <ip>` | verdict and evidence |
| `custom_list` | your own lists, without any network access |
| `batch --release --features fast -- [file]` | classifying many addresses quickly |
| `firewall --features fast` | a server that checks each connection and updates its lists daily |
| `proxy_risk` | scoring a connection to decide on a captcha |
| `details --features online -- <ip>` | owner, location and verdict, formatted |
| `online --features online -- <ip>` | the raw online report |
| `investigate --features investigate -- <ip>` | registry, Tor and route |

## Features

| Feature | Adds |
|---|---|
| `remote` (default) | downloading and updating (needs tokio) |
| `online` | `check_online` and `details` (owner, location) with proxycheck.io, VPNDetection or your own `OnlineIpVerifier` |
| `investigate` | `Investigator`: registry entry, Tor directory, reverse DNS, route |
| `fast` | multithreaded `kinds`, `check_many` and `check_file`, and faster IPv4 lookups; uses 16 MiB more memory |
| `cli` | the `vpn-detection` program |
| `asn` | `MaxMindAsn`: network owner from a GeoLite2-ASN file; known hosting companies count as datacenter |
| `mmap` | `unsafe MaxMindAsn::open_mmap`; read its safety rules first |
| `serde` | `Serialize` on result types |

Tests: `cargo test --all-features`; add `--test example_ips -- --include-ignored` to check the live lists.

`check_online` **sends the address to a third party**. Non-public addresses are never sent.
