use std::time::Duration;

use reqwest::{Client, StatusCode, header};

use super::dataset::MAX_BYTES;
use super::{DatabaseInfo, Dataset, Fetched, VpnDatabase};
use crate::{DatabaseError, ListFormat, StorageError};

/// A shared client with timeouts and a redirect limit.
pub(crate) fn client() -> reqwest::Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent(concat!("vpn-detection/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Runs slow work without holding up the async threads. Fails only while the runtime
/// is shutting down.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, StorageError> {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => Ok(done),
        Err(error) => match error.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(_) => Err(StorageError::ShuttingDown),
        },
    }
}

/// A plain IP / CIDR list behind a URL (GitHub raw, GitLab raw, your server, ...).
#[derive(Debug, Clone)]
pub struct HttpSource {
    info: DatabaseInfo,
    url: String,
    client: Client,
    format: ListFormat,
}

impl HttpSource {
    /// `url` must be `https`. Plain `http` is accepted for loopback hosts only.
    pub fn new(info: DatabaseInfo, url: impl Into<String>) -> Result<Self, DatabaseError> {
        let client = client().map_err(|source| DatabaseError::Http {
            id: info.id.clone(),
            source,
        })?;
        Self::with_client(info, url.into(), client)
    }

    /// Creating a client is slow, so feeds built together share one.
    pub(crate) fn with_client(
        info: DatabaseInfo,
        url: String,
        client: Client,
    ) -> Result<Self, DatabaseError> {
        let secure = reqwest::Url::parse(&url).is_ok_and(|u| {
            u.scheme() == "https"
                || (u.scheme() == "http"
                    && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
        });
        if !secure {
            return Err(DatabaseError::InsecureUrl { id: info.id, url });
        }
        Ok(Self {
            info,
            url,
            client,
            format: ListFormat::default(),
        })
    }

    /// How the response is laid out. Defaults to [`ListFormat::Lines`].
    pub fn format(mut self, format: ListFormat) -> Self {
        self.format = format;
        self
    }

    /// A file in a GitHub repository.
    pub fn github(
        info: DatabaseInfo,
        repository: &str,
        branch: &str,
        path: &str,
    ) -> Result<Self, DatabaseError> {
        Self::new(info, github_url(repository, branch, path))
    }

    /// A file in a gitlab.com project.
    pub fn gitlab(
        info: DatabaseInfo,
        project: &str,
        branch: &str,
        path: &str,
    ) -> Result<Self, DatabaseError> {
        Self::new(
            info,
            format!("https://gitlab.com/{project}/-/raw/{branch}/{path}"),
        )
    }
}

pub(super) fn github_url(repository: &str, branch: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{repository}/{branch}/{path}")
}

#[async_trait::async_trait]
impl VpnDatabase for HttpSource {
    fn info(&self) -> DatabaseInfo {
        self.info.clone()
    }

    async fn fetch(&self, revision: Option<&str>) -> Result<Fetched, DatabaseError> {
        let id = || self.info.id.clone();
        let http = |source: reqwest::Error| DatabaseError::Http {
            id: id(),
            source: source.without_url(),
        };

        let mut request = self.client.get(&self.url);
        if let Some(etag) = revision {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let mut response = request.send().await.map_err(http)?;
        if response.status() == StatusCode::NOT_MODIFIED && revision.is_some() {
            return Ok(Fetched::NotModified);
        }
        if response.status() != StatusCode::OK {
            return Err(DatabaseError::Status {
                id: id(),
                status: response.status().as_u16(),
            });
        }
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http)? {
            if body.len() + chunk.len() > MAX_BYTES {
                return Err(DatabaseError::TooLarge {
                    id: id(),
                    limit: MAX_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }
        let (info, format) = (self.info.clone(), self.format);
        let dataset = blocking(move || {
            let text =
                String::from_utf8(body).map_err(|_| DatabaseError::NotText(info.id.clone()))?;
            Dataset::parse_as(info, &text, format)
        })
        .await
        .map_err(|e| DatabaseError::Custom {
            id: id(),
            source: e.into(),
        })??;
        Ok(Fetched::Updated {
            dataset,
            revision: etag,
        })
    }
}
