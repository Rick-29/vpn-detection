use std::time::Duration;

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OnlineError {
    #[error("online verification request failed")]
    Http(#[source] reqwest::Error),
    #[error("online verifier returned HTTP status {0}")]
    Status(u16),
    #[error("online verifier rate limit reached")]
    RateLimited { retry_after: Option<Duration> },
    #[error("unexpected online verifier response: {0}")]
    Response(String),
    #[error("{0} is not a public address; it was not sent")]
    NotPublic(std::net::IpAddr),
}
