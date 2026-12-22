//! HTTPS client for the two control-plane endpoints. The proxy only ever
//! makes outbound calls; it never listens.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, IF_NONE_MATCH, USER_AGENT};
use reqwest::{StatusCode, Url};
use serde::Serialize;

use crate::bundle::{MAX_PAYLOAD_BYTES, SignedBundle};
use crate::event::SanitizedEvent;

pub const POLICY_PATH: &str = "/v1/policies/sync";
pub const TELEMETRY_PATH: &str = "/v1/telemetry/events";

#[derive(Debug)]
pub enum PolicyResponse {
    NotModified,
    Bundle(SignedBundle),
}

/// Why a telemetry upload failed.
#[derive(Debug)]
pub enum UploadError {
    /// The control plane refused the batch itself (HTTP 400, 413 or 422), for
    /// example a field value an older backend does not know. Sending the same
    /// batch again cannot succeed.
    Rejected(u16),
    /// Network, auth or server trouble: worth retrying later.
    Transient(anyhow::Error),
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(s) => write!(f, "telemetry rejected with HTTP {s}"),
            Self::Transient(e) => write!(f, "{e:#}"),
        }
    }
}

#[derive(Serialize)]
struct EventBatch<'a> {
    events: &'a [SanitizedEvent],
}

pub struct CloudClient {
    http: reqwest::Client,
    base: Url,
}

/// Bearer tokens may only travel over HTTPS, except to a loopback dev server.
fn validate_base(url: &str) -> Result<Url> {
    let u = Url::parse(url).with_context(|| format!("invalid API URL `{url}`"))?;
    let loopback = matches!(
        u.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
    );
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => bail!(
            "refusing to send API key to non-HTTPS URL `{url}` (http is allowed only for localhost)"
        ),
    }
}

impl CloudClient {
    pub fn new(base_url: &str, api_key: &str, proxy_id: &str) -> Result<Self> {
        let base = validate_base(base_url)?;
        let mut headers = HeaderMap::new();
        let mut auth = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .context("API key contains invalid characters")?;
        auth.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth);
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static(concat!("cygularity-proxy/", env!("CARGO_PKG_VERSION"))),
        );
        if let Ok(v) = HeaderValue::from_str(proxy_id) {
            headers.insert("x-cygularity-proxy-id", v);
        }
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            // Never forward the bearer token to a redirect target.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP client")?;
        Ok(Self { http, base })
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base.join(path).context("joining API URL")
    }

    pub async fn fetch_policy(&self, current_version: Option<u64>) -> Result<PolicyResponse> {
        let mut req = self.http.get(self.url(POLICY_PATH)?);
        if let Some(v) = current_version {
            req = req.header(IF_NONE_MATCH, format!("\"{v}\""));
        }
        let resp = req.send().await.context("policy sync request failed")?;
        match resp.status() {
            StatusCode::NOT_MODIFIED => return Ok(PolicyResponse::NotModified),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                bail!(
                    "API key rejected by control plane (HTTP {})",
                    resp.status().as_u16()
                )
            }
            s if !s.is_success() => bail!("policy sync failed with HTTP {}", s.as_u16()),
            _ => {}
        }
        if resp
            .content_length()
            .is_some_and(|l| l as usize > 2 * MAX_PAYLOAD_BYTES)
        {
            bail!("policy response too large");
        }
        // Stream with a cap: a chunked response has no Content-Length to check.
        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("reading policy response")? {
            if bytes.len() + chunk.len() > 2 * MAX_PAYLOAD_BYTES {
                bail!("policy response too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        let b: SignedBundle =
            serde_json::from_slice(&bytes).context("malformed policy response")?;
        Ok(PolicyResponse::Bundle(b))
    }

    pub async fn post_events(&self, events: &[SanitizedEvent]) -> Result<(), UploadError> {
        if events.is_empty() {
            return Ok(());
        }
        let url = self.url(TELEMETRY_PATH).map_err(UploadError::Transient)?;
        let resp = self
            .http
            .post(url)
            .json(&EventBatch { events })
            .send()
            .await
            .context("telemetry request failed")
            .map_err(UploadError::Transient)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        match status {
            StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNPROCESSABLE_ENTITY => Err(UploadError::Rejected(status.as_u16())),
            _ => Err(UploadError::Transient(anyhow::anyhow!(
                "telemetry upload failed with HTTP {}",
                status.as_u16()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_loopback_http() {
        assert!(validate_base("https://api.cygularity.com").is_ok());
        assert!(validate_base("http://localhost:8000").is_ok());
        assert!(validate_base("http://127.0.0.1:8000").is_ok());
        assert!(validate_base("http://api.cygularity.com").is_err());
        assert!(validate_base("http://localhost.evil.com").is_err());
        assert!(validate_base("ftp://x").is_err());
        assert!(validate_base("not a url").is_err());
    }
}
