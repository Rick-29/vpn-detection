# `vpn-detector` — implementation plan

**Status:** Proposed design  
**Crate name:** `vpn-detector`  
**Rust import:** `vpn_detector`  
**Primary goals:** fast local IP classification, pluggable intelligence sources, persistent data, reliable updates, and explicit error handling.

---

## 1. Product direction

Build `vpn-detector` as a standalone Rust library. It must not depend on Borealis or any other application, and it must not require a separate CLI or a `build.rs` download step.

The library should provide:

- Fast, synchronous, offline lookups after initialization.
- VPN, proxy, Tor, datacenter and ASN enrichment as distinct signals.
- Pluggable data providers implemented through public traits.
- Built-in providers for selected public GitHub/GitLab-hosted datasets.
- Persistent local storage of downloaded datasets and metadata.
- An explicit asynchronous `update_databases()` method.
- Optional ASN and online-verification integrations.
- Typed errors and update reports that explain partial failures.

### Non-goals

The crate should not claim to identify every VPN, prove that an IP is a residential address, or infer that a user is malicious merely because they use a VPN. IP intelligence is evidence for a consuming application's policy engine, not an authentication mechanism.

The initial release should not implement behavioral analysis, account correlation, TLS fingerprinting or packet inspection. Those require context that an IP intelligence library does not have.

## 2. Desired developer experience

The common path should be straightforward:

```rust
use std::net::IpAddr;
use vpn_detector::VpnDetector;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First run: loads an existing snapshot or bootstraps the default datasets.
    // Later runs: loads the persisted snapshot without downloading it again.
    let detector = VpnDetector::new().await?;

    let ip: IpAddr = "1.2.3.4".parse()?;

    // Fast, synchronous and local.
    if detector.is_vpn(ip) {
        println!("Known VPN endpoint");
    }

    // Detailed VPN-specific information, if there is a positive VPN match.
    if let Some(info) = detector.vpn(ip) {
        println!("{info:#?}");
    }

    // Complete local assessment, including optional ASN enrichment.
    let assessment = detector.lookup(ip)?;
    println!("{assessment:#?}");

    // Refresh explicitly when appropriate. No hidden background task.
    let report = detector.update_databases().await?;
    println!("{report:#?}");

    Ok(())
}
```

The API above is a design target; exact signatures should be finalized during the core-types phase.

### Initialization behavior

`VpnDetector::new().await` should:

1. Resolve the default data directory, unless the caller supplied one through the builder.
2. Create the directory if necessary and validate that it is usable.
3. Load and validate the current persisted snapshot, if one exists.
4. If there is no usable snapshot, bootstrap the configured default sources and persist the first snapshot.
5. Construct the in-memory indexes and return a ready detector.

It must **not** download data on every process start. A cached snapshot should make normal initialization local and predictable.

The first initialization therefore requires network access when no snapshot or user-supplied dataset exists. This must be clearly documented. An offline constructor or builder mode should be available for deployments that require a pre-provisioned data directory and must never access the network.

### Update behavior

`update_databases().await` should:

1. Fetch configured sources using bounded concurrency and timeouts.
2. Reuse HTTP connection pools and conditional request metadata where supported.
3. Parse and validate each successful response.
4. Merge records while preserving source provenance and category distinctions.
5. Build a complete candidate snapshot without modifying the active one.
6. Persist the candidate snapshot transactionally.
7. Atomically publish the new in-memory snapshot only after persistence succeeds.
8. Return an `UpdateReport` describing updated, unchanged, failed and retained sources.

If an update fails, the previous last-known-good snapshot must remain usable.

---

## 3. Core architecture

Keep the runtime lookup path separate from network acquisition and persistence.

```text
                         Public API
                     VpnDetector / Builder
                              |
                 +------------+------------+
                 |                         |
           Lookup path                Update path
                 |                         |
        Immutable Snapshot          Update Coordinator
                 |                         |
       +---------+---------+       +---------+----------+
       |         |         |       |                    |
   VPN index  Proxy index ASN    VpnDatabase       AsnDatabase
       |       Tor index lookup   providers         providers
       |         |         |       |                    |
       +---------+---------+       +---------+----------+
                 |                           |
           IpAssessment               Validate / merge
                                             |
                                      Persistent Store
                                             |
                                      Atomic snapshot swap
```

### Main modules

- **`detector`** — public `VpnDetector`, lookup methods and snapshot access.
- **`builder`** — data directory, sources, optional providers and initialization policy.
- **`assessment`** — public classifications, evidence and result types.
- **`network`** — IP normalization, CIDR indexes and prefix matching.
- **`database`** — `VpnDatabase`, built-in data-source adapters and ingestion.
- **`asn`** — `AsnLookup`, ASN database providers and optional MaxMind integration.
- **`online`** — optional external IP intelligence verification.
- **`storage`** — manifests, snapshots, integrity checks and atomic persistence.
- **`update`** — update coordinator, source outcomes and update reports.
- **`error`** — typed public and internal errors.

Do not expose internal index or storage implementation details as part of the stable public API.

## 4. Public data model

The data model should preserve multiple independent signals. Do not collapse VPN, hosting, proxy and Tor into one boolean or one mutually exclusive enum: a network can appear in more than one source or category.

A starting point:

```rust
pub enum NetworkCategory {
    Vpn,
    Datacenter,
    PublicProxy,
    ResidentialProxy,
    TorExit,
}

pub enum EvidenceKind {
    ProviderPublished,
    CuratedNetwork,
    Heuristic,
}

pub struct NetworkRecord {
    pub network: IpNetwork,
    pub category: NetworkCategory,
    pub provider: Option<String>,
    pub evidence: EvidenceKind,
}

pub struct Evidence {
    pub network: IpNetwork,
    pub source_id: String,
    pub source_name: String,
    pub category: NetworkCategory,
    pub kind: EvidenceKind,
    pub provider: Option<String>,
}

pub struct VpnInfo {
    pub providers: Vec<String>,
    pub matched_networks: Vec<IpNetwork>,
    pub evidence: Vec<Evidence>,
}

pub struct IpAssessment {
    pub ip: IpAddr,
    pub vpn: Option<VpnInfo>,
    pub proxy: Vec<Evidence>,
    pub tor: Vec<Evidence>,
    pub datacenter: Vec<Evidence>,
    pub asn: Option<AsnInfo>,
}
```

Treat this as a first draft. Public structs and enums should be reviewed for semver stability before `1.0.0`; consider `#[non_exhaustive]` for public enums and result structs where appropriate.

### Important semantic rules

- `is_vpn(ip) == false` means **no configured VPN source matched**. It does not mean that the IP is a confirmed residential IP or that it is safe.
- A datacenter ASN or hosting CIDR must not, by itself, make `is_vpn()` return `true`.
- A known VPN match should preserve which source and prefix produced it.
- A missing ASN record is a normal absence of data, not an error.
- A failed ASN database read is an operational error, not an unknown or clean result.
- A residential ISP classification does not rule out a residential proxy.

## 5. Runtime lookup API

Expose three clear levels of lookup:

```rust
impl VpnDetector {
    /// Fast VPN-only check. Uses the in-memory VPN index only.
    pub fn is_vpn(&self, ip: IpAddr) -> bool;

    /// Returns aggregated details when at least one VPN source matches.
    pub fn vpn(&self, ip: IpAddr) -> Option<VpnInfo>;

    /// Returns all locally available intelligence, including optional ASN data.
    pub fn lookup(&self, ip: IpAddr) -> Result<IpAssessment, LookupError>;
}
```

### Performance requirements

- `is_vpn()` must be synchronous and must not perform HTTP requests, ASN lookups, disk access, parsing, string normalization or unnecessary heap allocations.
- `vpn()` may allocate because it creates a detailed result with evidence.
- `lookup()` should only query optional enrichment providers that the caller has configured.
- The runtime snapshot and indexes should be immutable. Build new indexes during initialization or update, not during a request.
- The detector should be cheap to clone by sharing its internal state through `Arc`.

Use separate indexes for VPN, datacenter, public proxy, residential proxy and Tor ranges. A single prefix table can hide a broader match when a more-specific prefix overlaps it. Separate category indexes preserve evidence from all categories. Within each category, retain multiple source records for the same prefix rather than silently overwriting one source with another.

Normalize IPv4-mapped IPv6 addresses consistently before matching. Support IPv4 and IPv6 from the first release. Do not expand CIDR ranges into individual IP addresses.

## 6. Extensible database traits

### 6.1 `VpnDatabase`

External developers should be able to implement a source that downloads or reads its own data, parses it and returns normalized records.

A simple initial interface:

```rust
#[async_trait::async_trait]
pub trait VpnDatabase: Send + Sync {
    fn metadata(&self) -> DatabaseMetadata;

    async fn load(&self) -> Result<VpnDataset, DatabaseError>;
}
```

`VpnDataset` should contain normalized `NetworkRecord` values and source metadata. `DatabaseMetadata` should include a stable source ID, display name, source URL, data license/attribution, source version when available and expected data category.

The trait should not force every external implementer to use Reqwest. Built-in HTTP providers may use the crate's shared Reqwest client internally; custom implementations may use another client, a local file, an internal API or a proprietary format.

An alternative is a lower-level fetch/parse trait if users need to reuse a common HTTP client. Prefer the simpler `load()` contract for the first release; avoid exposing transport implementation details unnecessarily.

### 6.2 Built-in providers

Implement generic adapters before adding one type per repository:

- `CidrTextDatabase` — parses newline-delimited IPs and CIDRs, comments and blank lines.
- `JsonDatabase` — optional adapter for structured JSON sources.
- GitHub raw URL and GitLab raw URL convenience constructors, both using the same HTTP transport and parser where possible.
- Default source configurations for the chosen VPN and datacenter feeds.

A raw GitHub/GitLab file URL is usually sufficient; a dedicated GitHub API integration should only be added if release metadata, tags or commit resolution are required.

The source parser must validate every record, normalize host addresses to `/32` or `/128` when the format permits that convention, retain line-level error context and report duplicate records. Never silently treat malformed data as valid.

### 6.3 ASN lookup and ASN data updates

Keep runtime lookup separate from obtaining/updating an ASN database:

```rust
pub trait AsnLookup: Send + Sync {
    fn lookup(&self, ip: IpAddr) -> Result<Option<AsnInfo>, AsnLookupError>;
}

#[async_trait::async_trait]
pub trait AsnDatabase: Send + Sync {
    fn metadata(&self) -> DatabaseMetadata;

    async fn update(&self, store: &DatabaseStore) -> Result<AsnArtifact, AsnDatabaseError>;
}
```

`AsnLookup` is synchronous because it is used by the local assessment path. `AsnDatabase` is optional and handles acquiring/updating the underlying data. A MaxMind implementation can provide both. A consumer can also supply an entirely custom `AsnLookup` without adopting MaxMind.

The MaxMind integration should be optional behind a feature. Start with an owned in-memory reader; only add memory mapping after benchmarks demonstrate a meaningful benefit.

## 7. Optional online verification

Online verification is distinct from the local VPN database and should be opt-in.

A server cannot determine a client's VPN by making an ordinary HTTP request to a website: that outgoing request normally uses the server's own public IP, not the incoming client's IP. The useful online operation is querying a third-party IP-intelligence API with the original client IP as a parameter.

Expose a separate abstraction:

```rust
#[async_trait::async_trait]
pub trait OnlineIpVerifier: Send + Sync {
    async fn verify(&self, ip: IpAddr) -> Result<OnlineAssessment, OnlineError>;
}
```

Requirements:

- Do not call it from `is_vpn()` or ordinary local `lookup()`.
- Reuse a single configured Reqwest client and connection pool.
- Set connect and total timeouts.
- Limit response body size.
- Handle HTTP status, API rate limits and `Retry-After`.
- Use bounded retries only for appropriate transient failures.
- Cache results with configurable TTLs and provider-specific cache rules.
- Document that the client's IP is disclosed to the external provider.
- Never silently convert provider failure into a negative VPN result.

Possible feature: `online`. Keep API credentials out of source code and logs.

## 8. Persistent storage and update lifecycle

This is the core of the no-CLI design.

### 8.1 Default data directory

Use an OS-appropriate application data directory, not the current working directory. A crate such as `directories` can resolve platform locations. Allow callers to override the path through the builder.

The directory should be stable across process restarts and should have documented permissions. The library must not write to the crate source tree or Cargo registry directory.

### 8.2 Suggested layout

```text
vpn-detector-data/
├── current.json
├── snapshots/
│   ├── <snapshot-id-1>/
│   │   ├── manifest.json
│   │   ├── sources/
│   │   │   ├── provider-a.txt
│   │   │   └── provider-b.txt
│   │   └── asn/
│   │       └── asn.mmdb
│   └── <snapshot-id-2>/
│       ├── manifest.json
│       └── ...
└── update.lock
```

The exact filenames are implementation details. Source IDs must be sanitized before being used in paths; never concatenate untrusted source names directly into filesystem paths.

### 8.3 What to persist

Persist at least:

- The raw downloaded source artifact, for auditability and reproducibility.
- A manifest containing source ID, URL, retrieval time, upstream version/commit when available, ETag, Last-Modified, byte length, SHA-256, license/attribution and parser/schema version.
- ASN database artifacts when configured.

For the first version, rebuilding in-memory CIDR indexes from validated cached source files at startup is likely sufficient. Do not introduce a complicated custom binary cache format before startup benchmarks show it is needed. If parsing becomes a measurable startup bottleneck, add a versioned normalized cache in a later release.

A locally calculated SHA-256 is useful for detecting accidental corruption and identifying exact content. It does not prove that an upstream dataset is authentic unless compared with a trusted upstream checksum or signature.

### 8.4 Transactional update sequence

Never update the live files in place.

1. Acquire an in-process update mutex. Add a cross-process file lock if multiple processes may share one data directory.
2. Create a uniquely named staging directory on the same filesystem as the final snapshots.
3. Fetch sources with bounded concurrency.
4. Reuse ETag and Last-Modified headers; treat HTTP 304 as unchanged.
5. Enforce HTTPS by default, timeouts, redirect limits and maximum response sizes.
6. Parse and validate downloaded data before accepting it.
7. Preserve the previous artifact for a source that failed to update; do not replace it with an empty dataset.
8. Build a complete candidate snapshot and manifest.
9. Flush and sync the required files where supported.
10. Commit the immutable snapshot directory.
11. Atomically update the small current-snapshot pointer/manifest using a tested cross-platform atomic-replacement strategy.
12. Construct or finalize the immutable in-memory snapshot and publish it with an atomic `Arc` swap.
13. Retain at least one previous known-good snapshot for rollback.

The active snapshot must only change after all required validation and persistence steps have succeeded. If persistence fails, keep serving the old in-memory snapshot.

Avoid assuming that replacing an existing file by rename behaves identically on every operating system. Test the commit strategy on Windows, macOS and Linux, or use a well-tested atomic-write helper.

### 8.5 Update failure policy

A useful default is **retain last-known-good data per source**:

- If source A succeeds and source B fails, update A and retain B's last successful artifact.
- Report B as stale/failed in `UpdateReport`.
- If this is the first bootstrap and no usable VPN dataset can be obtained, initialization should fail with a clear error.
- Never publish an empty or incomplete snapshot just because a download returned an empty response or failed parsing.
- Offer a strict all-sources-required mode for consumers who prefer update failure over partial refresh.

A successful partial update should be distinguishable from a completely successful update.

### 8.6 Update report

Return structured information, not just `()`:

```rust
pub struct UpdateReport {
    pub snapshot_id: String,
    pub updated: Vec<SourceUpdate>,
    pub unchanged: Vec<SourceUpdate>,
    pub failed: Vec<SourceFailure>,
    pub retained_stale: Vec<SourceUpdate>,
    pub started_at: SystemTime,
    pub completed_at: SystemTime,
}
```

Include record counts, source versions and dataset age in per-source results. Distinguish fatal transaction failures (returned as `Err`) from source-level failures that can be represented in a partial-success report.

### 8.7 No hidden scheduler

Do not spawn an implicit background thread or timer. The consuming application decides when to call `update_databases()`—at startup, on an admin endpoint, periodically from its existing scheduler, or during maintenance. This keeps the library predictable and avoids surprising network traffic.

---

## 9. Error-handling design

Use `thiserror` for public library errors. `anyhow` may be useful in examples or internal binaries, but should not replace typed errors in the public API.

Suggested error families:

- `InitError` — data directory, no usable snapshot, bootstrap failure.
- `DatabaseError` — fetch, HTTP status, body limit, parse and validation failures.
- `AsnDatabaseError` — ASN download, integrity or format failures.
- `AsnLookupError` — local ASN reader/decoder failures.
- `LookupError` — errors from optional runtime enrichment.
- `UpdateError` — lock, staging, persistence, snapshot commit or publication failures.
- `OnlineError` — external verifier timeout, HTTP/API error, rate limit or response decoding.

### Error-handling rules

1. Preserve underlying causes using `#[source]` or `#[from]` where appropriate.
2. Include useful context: source ID, URL (with secrets redacted), line number, invalid value and path where safe.
3. Treat no match as a normal result, not an error.
4. Treat no ASN record as `Ok(None)`.
5. Treat a corrupt ASN database as an error; do not hide it as a clean result.
6. Do not panic on malformed remote input, oversized responses or unsupported formats.
7. Avoid logging API tokens, authorization headers or full signed URLs.
8. Make tolerant parsing explicit and return counts of rejected records. Strict mode should reject datasets that fail configured validation thresholds.
9. Never erase the last-known-good database after a failed refresh.

For text CIDR feeds, allow comments and blank lines, reject invalid IPs/prefixes with line context, detect duplicates, and impose a maximum number of records and maximum input size. Do not silently ignore every parse error.

---

## 10. Performance and concurrency plan

The central performance objective is to make lookups independent of network and disk I/O.

### Runtime path

- Build indexes once during initialization/update.
- Keep a separate prefix index per network category.
- Normalize the input address once.
- Make `is_vpn()` perform only the VPN index lookup.
- Query ASN information only for full assessments or when explicitly requested.
- Avoid cloning provider names or evidence on the boolean path.
- Share the immutable detector state through `Arc`.
- Consider `arc-swap` for lock-free snapshot reads and replacement. A simple `RwLock<Arc<Snapshot>>` is acceptable initially if benchmarks show it is sufficient.

### Update path

- Reuse one Reqwest client per update subsystem.
- Use bounded concurrent downloads; do not spawn an unbounded task per source.
- Configure connect/request timeouts and a maximum response size.
- Move CPU-heavy parsing/index construction off an async runtime worker when dataset size warrants it.
- Prevent simultaneous updates in one detector instance.
- If the data directory may be shared by processes, add an OS-backed file lock and test stale-lock recovery.

### Memory mapping

Do not make mmap the initial default. Start with owned database bytes and benchmark startup time, resident memory and lookup latency.

If mmap is later supported:

- Keep the mapped file immutable for the lifetime of the reader.
- Write each update to a new versioned filename; never truncate or overwrite the active mapped file.
- Keep old snapshot files alive while readers may still reference them.
- Document the safety constraints of the MaxMind mmap API.

### Benchmarks

Use Criterion to measure:

- IPv4 VPN hit and miss.
- IPv6 VPN hit and miss.
- Proxy/Tor/datacenter lookup.
- Overlapping prefixes and multiple evidence sources.
- `is_vpn()` versus detailed `vpn()` and `lookup()`.
- ASN lookup.
- Index construction and database loading.
- Cold start from persisted data.
- Update and atomic snapshot swap under concurrent readers.
- Memory consumption with representative datasets.

Benchmark realistic feed snapshots. Do not promise nanosecond performance or a particular memory footprint until measured on documented hardware.

---

## 11. Dataset and classification quality

Initial source candidates:

- Joe12387/open-source-vpn-ip-lists — provider-published VPN endpoint lists; preserve the source's stated limitations and license.
- X4BNet/lists_vpn `output/vpn/` — VPN network ranges.
- X4BNet/lists_vpn `output/datacenter/` — broader datacenter/hosting intelligence; do not label every match as VPN.
- IPLocate ASN data or MaxMind GeoLite2-ASN — ASN enrichment, not standalone proof of VPN usage.
- Optional commercial anonymous-IP feeds — only when the consumer supplies the required license/credentials.

For each source, retain its license and attribution in code documentation and the persisted manifest. Review upstream and derived-data licensing before redistributing bundled data. Do not assume the crate's MIT/Apache code license changes the license of downloaded datasets.

### Classification principles

- Provider-published endpoint and curated VPN CIDR matches are strong VPN evidence.
- Hosting/datacenter ASN is supporting network context, not proof of VPN use.
- ASN organization keyword matching is heuristic only and must not create a definitive VPN classification.
- A residential ASN does not prove a direct connection; residential proxies exist.
- TLS fingerprints and traffic patterns are outside the core IP-only detector and should not be presented as reliable VPN proof.

---

## 12. Feature and dependency strategy

Keep dependencies feature-gated where practical. A starting feature design:

```toml
[features]
default = ["remote"]
remote = ["dep:reqwest", "dep:tokio", "dep:async-trait"]
asn-maxmind = ["dep:maxminddb"]
mmap = ["asn-maxmind", "maxminddb/mmap"]
online = ["remote"]
serde = ["dep:serde"]
```

This is a proposed feature layout, not a final dependency lock. Verify compatible versions and feature names when implementing.

Possible dependencies:

- `ip_network` — address/CIDR representation.
- `ip_network_table` — prefix indexes.
- `thiserror` — typed error definitions.
- `async-trait` — object-safe asynchronous provider traits.
- `reqwest` — built-in HTTP sources and optional online verification.
- `tokio` — async runtime integration for remote updates.
- `directories` — platform-appropriate persistent data directory.
- `arc-swap` — fast immutable snapshot replacement, if needed.
- `maxminddb` — optional ASN database reader.
- `serde` — optional public serialization support.
- `sha2` — local artifact hashes.
- `tempfile` — tests and safe staging support.
- `criterion` — benchmarks.
- `proptest` — property-based IP/CIDR tests.

Avoid making every dependency mandatory. Users who only need local CIDR matching should be able to disable remote, ASN and online features.

---

## 13. Suggested project structure

```text
vpn-detector/
├── Cargo.toml
├── README.md
├── CHANGELOG.md
├── LICENSE-MIT
├── LICENSE-APACHE
├── src/
│   ├── lib.rs
│   ├── detector.rs
│   ├── builder.rs
│   ├── assessment/
│   │   ├── mod.rs
│   │   ├── evidence.rs
│   │   └── types.rs
│   ├── network/
│   │   ├── mod.rs
│   │   ├── index.rs
│   │   └── normalize.rs
│   ├── database/
│   │   ├── mod.rs
│   │   ├── trait.rs
│   │   ├── metadata.rs
│   │   ├── parser.rs
│   │   └── providers/
│   │       ├── mod.rs
│   │       ├── cidr_text.rs
│   │       ├── github.rs
│   │       └── gitlab.rs
│   ├── asn/
│   │   ├── mod.rs
│   │   ├── trait.rs
│   │   └── maxmind.rs
│   ├── online/
│   │   ├── mod.rs
│   │   └── trait.rs
│   ├── storage/
│   │   ├── mod.rs
│   │   ├── layout.rs
│   │   ├── manifest.rs
│   │   └── atomic.rs
│   ├── update/
│   │   ├── mod.rs
│   │   ├── coordinator.rs
│   │   └── report.rs
│   └── error.rs
├── tests/
│   ├── ipv4.rs
│   ├── ipv6.rs
│   ├── overlapping_ranges.rs
│   ├── data_sources.rs
│   ├── persistence.rs
│   ├── updates.rs
│   └── concurrent_reads.rs
├── benches/
│   └── lookup.rs
└── examples/
    ├── basic.rs
    ├── custom_database.rs
    └── online_verification.rs
```

Keep the public surface re-exported from `lib.rs` so users do not depend on internal module paths.

---

## 14. Testing and validation plan

### Unit tests

- IPv4 and IPv6 CIDR parsing.
- Single IP normalization to `/32` and `/128` where supported.
- IPv4-mapped IPv6 normalization.
- Duplicate and overlapping ranges.
- Multiple sources matching the same prefix.
- Category separation: a datacenter match must not become a VPN match.
- Special-purpose addresses: loopback, private, link-local, multicast and documentation ranges.
- Malformed records, invalid prefix lengths and oversized data.
- ASN found, ASN missing and ASN database failure.

### Integration tests

Use a local mock HTTP server; do not rely on live GitHub/GitLab during normal CI.

Test:

- Successful initial bootstrap.
- Restart loading from persistent data without network access.
- `ETag` / `If-None-Match` and HTTP 304 behavior.
- `Last-Modified` conditional requests where supported.
- Timeout, connection failure, 404, 429 and 5xx responses.
- Oversized and malformed responses.
- Partial source failures retaining old data.
- Fatal storage/commit failures retaining the active snapshot.
- Process interruption during staging/commit.
- Concurrent lookups while an update publishes a new snapshot.
- Multiple update attempts and update locking.

### Reproducible accuracy tests

Use pinned, versioned fixtures rather than current live feeds. Record expected matches and source provenance. Measure precision and recall against a labelled test set, but do not publish a global accuracy percentage without a credible and representative ground truth.

### CI checks

- `cargo fmt --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --all-features`
- `cargo test --no-default-features`
- Feature-combination tests for `asn-maxmind`, `online` and `mmap`.
- `cargo package --list`
- `cargo publish --dry-run`
- Dependency advisory and license audits.
- Tests on Linux, Windows and macOS for persistent storage and atomic replacement.

---

## 15. Ordered implementation milestones

### Milestone 1 — Core API and local engine

- Create the crate and module layout.
- Add typed errors with `thiserror`.
- Implement public result and evidence types.
- Implement IPv4/IPv6 normalization.
- Build separate VPN, proxy, Tor and datacenter prefix indexes.
- Implement `is_vpn()`, `vpn()` and local `lookup()`.
- Add fixtures and initial Criterion benchmarks.

**Exit criteria:** local lookups work without HTTP, filesystem access after initialization, or ASN dependencies; categories and evidence remain distinct.

### Milestone 2 — Pluggable sources

- Define `VpnDatabase` and `DatabaseMetadata`.
- Define `VpnDataset` and validation reports.
- Implement CIDR text parsing.
- Implement GitHub/GitLab raw-source adapters or generic URL-backed CIDR sources.
- Add Joe12387 and X4BNet default source configurations.
- Preserve source IDs, licenses, versions and provenance.

**Exit criteria:** an external user can implement a custom source without modifying the crate, and built-in sources produce normalized records.

### Milestone 3 — Persistent initialization

- Add configurable data directory and platform default.
- Define snapshot manifest and storage layout.
- Load existing snapshots on initialization.
- Implement first-run bootstrap when no snapshot exists.
- Add strict validation and data-integrity checks.

**Exit criteria:** first run can initialize from default sources; a subsequent process can initialize from disk without contacting the network.

### Milestone 4 — `update_databases()`

- Implement the update coordinator.
- Add bounded concurrency and HTTP timeouts.
- Add ETag/Last-Modified support.
- Stage and validate new data.
- Implement last-known-good retention and partial update reports.
- Commit immutable snapshots atomically.
- Publish new in-memory state without blocking ongoing lookups.

**Exit criteria:** a failed or interrupted refresh never destroys the active snapshot; readers see either the old complete snapshot or the new complete snapshot, never a partially constructed index.

### Milestone 5 — ASN support

- Define `AsnLookup` and `AsnDatabase`.
- Implement optional MaxMind ASN reading.
- Make ASN errors distinguishable from missing records.
- Add owned-buffer support first.
- Benchmark startup and lookup cost before adding mmap.

**Exit criteria:** ASN data enriches detailed assessments but never causes hosting networks to be reported as confirmed VPNs.

### Milestone 6 — Optional online verification

- Define `OnlineIpVerifier` and `OnlineAssessment`.
- Add optional Reqwest-backed providers.
- Implement timeouts, response limits, rate-limit handling and TTL caching.
- Document IP disclosure and privacy implications.

**Exit criteria:** online verification is explicit and cannot accidentally run from `is_vpn()` or local lookup methods.

### Milestone 7 — Hardening and publication

- Complete concurrency, crash-recovery and platform storage tests.
- Benchmark realistic data sizes and update behavior.
- Audit dependency and dataset licensing.
- Finalize README, examples, API docs and limitations.
- Test the published package contents and feature combinations.
- Publish an initial `0.x` release and stabilize the API before `1.0.0`.

---

## 16. Key decisions to preserve throughout implementation

1. **No CLI and no network downloads in `build.rs`.** Initialization and updates are library methods.
2. **First-run bootstrap, then persistent local operation.** Normal startup should not fetch remote data again.
3. **Explicit refresh.** `update_databases()` performs the update; the library does not silently spawn a scheduler.
4. **Last-known-good retention.** A failed source or failed transaction must not erase working intelligence.
5. **Immutable runtime snapshots.** Build offline, validate, persist, then swap.
6. **Evidence-based classification.** Preserve the source, matched prefix, provider and strength of each signal.
7. **Separate VPN and datacenter classifications.** Hosting infrastructure is not automatically a VPN.
8. **Optional enrichment.** ASN and online checks must not burden the fast boolean lookup path.
9. **Typed failures.** Missing data, stale data, source failure and corrupt local data are different states.
10. **No false trust conclusion.** No match means unknown, not clean or residential.

The resulting crate should be easy to install and use, while retaining enough extension points for consumers to supply their own VPN feeds, ASN databases and optional online intelligence providers.
