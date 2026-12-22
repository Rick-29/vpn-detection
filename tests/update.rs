#![cfg(feature = "remote")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{info, serve};
use vpn_detection::{Category, Error, HttpSource, VpnDetector, VpnDetectorBuilder};

type Response = Arc<Mutex<(u16, String)>>;

fn server(body: &str) -> (Response, String) {
    let response = Arc::new(Mutex::new((200, body.to_owned())));
    (Arc::clone(&response), serve(response))
}

fn builder(dir: &Path, urls: &[(&str, &str)]) -> VpnDetectorBuilder {
    let mut builder = VpnDetector::builder()
        .data_dir(dir)
        .without_default_databases();
    for (id, url) in urls {
        builder = builder.remote(HttpSource::new(info(id, Category::Vpn), *url).unwrap());
    }
    builder
}

fn vpn(detector: &VpnDetector, ip: &str) -> bool {
    detector.is_vpn(ip.parse().unwrap())
}

#[tokio::test]
async fn bootstraps_then_loads_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (response, url) = server("203.0.113.1\n");
    let detector = builder(dir.path(), &[("a", &url)]).build().await.unwrap();
    assert!(vpn(&detector, "203.0.113.1"));

    *response.lock().unwrap() = (500, String::new());
    let offline = builder(dir.path(), &[("a", &url)])
        .offline()
        .build()
        .await
        .unwrap();
    assert!(vpn(&offline, "203.0.113.1"));
    assert!(matches!(
        offline.update_databases().await,
        Err(Error::Offline)
    ));
}

#[tokio::test]
async fn updates_swap_in_new_data_and_honor_etags() {
    let dir = tempfile::tempdir().unwrap();
    let (response, url) = server("203.0.113.1\n");
    let detector = builder(dir.path(), &[("a", &url)]).build().await.unwrap();

    let report = detector.update_databases().await.unwrap();
    assert_eq!((report.updated.len(), report.unchanged.len()), (0, 1));

    // Forget the stored ETag so the server sends the new body.
    let manifest = std::fs::read_to_string(manifest_path(dir.path())).unwrap();
    std::fs::write(manifest_path(dir.path()), manifest.replace("\"v1\"", "")).unwrap();
    response.lock().unwrap().1 = "203.0.113.2\n".to_owned();
    let clone = detector.clone();
    let report = tokio::spawn(async move { clone.update_databases().await });
    assert_eq!(report.await.unwrap().unwrap().updated.len(), 1);
    assert!(vpn(&detector, "203.0.113.2") && !vpn(&detector, "203.0.113.1"));
}

#[tokio::test]
async fn failures_keep_last_known_good_data() {
    let dir = tempfile::tempdir().unwrap();
    let (_, good) = server("203.0.113.1\n");
    let (bad, flaky) = server("203.0.113.9\n");
    let urls = [("good", good.as_str()), ("flaky", flaky.as_str())];
    let detector = builder(dir.path(), &urls).build().await.unwrap();

    for broken in [
        (500, "x"),
        (404, "x"),
        (429, "x"),
        (200, ""),
        (200, "<html>"),
    ] {
        *bad.lock().unwrap() = (broken.0, broken.1.to_owned());
        // Drop the revision so the server cannot answer 304.
        let manifest = std::fs::read_to_string(manifest_path(dir.path())).unwrap();
        std::fs::write(manifest_path(dir.path()), manifest.replace("\"v1\"", "")).unwrap();
        let report = detector.update_databases().await.unwrap();
        assert_eq!(report.failed.len(), 1, "{broken:?}");
        assert!(report.failed[0].retained);
        assert!(vpn(&detector, "203.0.113.9"), "{broken:?}");
    }

    let strict = builder(dir.path(), &urls).strict().build().await.unwrap();
    let manifest = std::fs::read_to_string(manifest_path(dir.path())).unwrap();
    std::fs::write(manifest_path(dir.path()), manifest.replace("\"v1\"", "")).unwrap();
    assert!(matches!(
        strict.update_databases().await,
        Err(Error::Update(_))
    ));
}

fn manifest_path(dir: &Path) -> std::path::PathBuf {
    let current = std::fs::read_to_string(dir.join("current")).unwrap();
    dir.join("snapshots").join(current).join("manifest")
}

#[tokio::test]
async fn first_run_without_any_data_fails_with_causes() {
    let dir = tempfile::tempdir().unwrap();
    let (response, url) = server("");
    response.lock().unwrap().0 = 503;
    let error = builder(dir.path(), &[("a", &url)])
        .build()
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("503"), "{error}");
}

#[tokio::test]
async fn corrupt_cache_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("current"), "../../etc").unwrap();
    let result = builder(dir.path(), &[]).offline().build().await;
    assert!(matches!(result, Err(Error::Storage(_))));
}

#[test]
fn plain_http_is_refused() {
    assert!(HttpSource::new(info("a", Category::Vpn), "http://example.com/x").is_err());
}

/// Always has new data, without any network delay.
struct Large(vpn_detection::Dataset);

#[async_trait::async_trait]
impl vpn_detection::VpnDatabase for Large {
    fn info(&self) -> vpn_detection::DatabaseInfo {
        self.0.info().clone()
    }

    async fn fetch(
        &self,
        _: Option<&str>,
    ) -> Result<vpn_detection::Fetched, vpn_detection::DatabaseError> {
        Ok(vpn_detection::Fetched::Updated {
            dataset: self.0.clone(),
            revision: None,
        })
    }
}

/// Everything shares one thread here, so blocking it would stop the ticks.
#[tokio::test(flavor = "current_thread")]
async fn updating_does_not_stall_other_tasks() {
    use std::time::{Duration, Instant};

    let list: String = (0..150_000u32)
        .map(|i| format!("{}\n", std::net::Ipv4Addr::from(0x0b00_0000 + i * 300)))
        .collect();
    let list = vpn_detection::Dataset::parse(info("large", Category::Vpn), &list).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let detector = VpnDetector::builder()
        .data_dir(dir.path())
        .without_default_databases()
        .remote(Large(list))
        .build()
        .await
        .unwrap();

    let start = Instant::now();
    let update = detector.update_databases();
    tokio::pin!(update);
    let (mut last, mut longest) = (start, Duration::ZERO);
    loop {
        tokio::select! {
            result = &mut update => {
                assert_eq!(result.unwrap().updated.len(), 1);
                break;
            }
            () = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
        longest = longest.max(last.elapsed());
        last = Instant::now();
    }
    longest = longest.max(last.elapsed());
    let total = start.elapsed();
    assert!(longest < total / 3, "stalled for {longest:?} of {total:?}");
}
