mod cache;
mod detector_ext;
mod error;
mod fetch;
mod proxycheck;
mod traits;
mod vpndetection;

pub use detector_ext::VerifiedAssessment;
pub use error::OnlineError;
pub use proxycheck::ProxyCheckVerifier;
pub use traits::{Location, OnlineAssessment, OnlineIpVerifier};
pub use vpndetection::VpnDetectionVerifier;

/// Makes text from a service safe to print: host names and contact fields are chosen by
/// strangers and could otherwise carry terminal commands or reverse the text direction.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(300)
        .collect::<String>()
        .trim()
        .to_owned()
}
