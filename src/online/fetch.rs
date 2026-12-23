use std::time::Duration;

use reqwest::{RequestBuilder, StatusCode, header};

use super::OnlineError;

const MAX_BODY: usize = 64 * 1024;

/// The body of a successful answer, asked for once more after a transient failure.
pub(super) async fn fetch(request: RequestBuilder) -> Result<Vec<u8>, OnlineError> {
    let again = request.try_clone();
    match (send(request).await, again) {
        (Err(OnlineError::Http(_) | OnlineError::Status(500..)), Some(again)) => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            send(again).await
        }
        (result, _) => result,
    }
}

async fn send(request: RequestBuilder) -> Result<Vec<u8>, OnlineError> {
    // `without_url` keeps the API key and address out of error messages.
    let http = |e: reqwest::Error| OnlineError::Http(e.without_url());
    let mut response = request.send().await.map_err(http)?;
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .map(Duration::from_secs);
        return Err(OnlineError::RateLimited { retry_after });
    }
    if !response.status().is_success() {
        return Err(OnlineError::Status(response.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(http)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(OnlineError::Response("body too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
