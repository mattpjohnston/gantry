use thiserror::Error;
use url::Url;

/// Errors returned by [`crate::ScaleSetClient`].
#[derive(Debug, Error)]
pub enum ScaleSetError {
    /// Target URL or repository slug is invalid.
    #[error("invalid GitHub config URL `{url}`: {reason}")]
    InvalidConfigUrl { url: String, reason: String },

    /// Authentication credentials failed local validation.
    #[error("invalid authentication configuration: {0}")]
    InvalidAuth(String),

    /// HTTP transport error while talking to GitHub or the Actions broker (URL stripped).
    #[error("HTTP request to {endpoint} failed: {source}")]
    Transport {
        endpoint: String,
        #[source]
        source: reqwest::Error,
    },

    /// Unexpected HTTP status code returned by GitHub or the Actions broker.
    #[error("HTTP {status} from {endpoint}: {body}")]
    HttpStatus {
        endpoint: String,
        status: u16,
        body: String,
    },

    /// Failed to decode a JSON response payload.
    #[error("failed to decode JSON from {endpoint}: {source}")]
    Decode {
        endpoint: String,
        #[source]
        source: serde_json::Error,
    },

    /// Required field was missing or empty in a service response.
    #[error("incomplete response from {endpoint}: {reason}")]
    InvalidResponse { endpoint: String, reason: String },
}

/// Redacts query parameters and credentials from a URL before logging or returning it in errors.
pub(crate) fn redact_url(url: &Url) -> String {
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    if sanitized.query().is_some() {
        sanitized.set_query(Some("REDACTED"));
    }
    sanitized.set_fragment(None);
    sanitized.to_string()
}
