use crate::config::CtfEntry;
use crate::console::ConsoleAdapter;
use crate::ctfd::CtfdAdapter;
use crate::http::CtfHttp;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use std::sync::Arc;

/// Normalized challenge entry used by list_challenges.
#[allow(dead_code)]
pub struct ChallengeEntry {
    pub id: String,
    pub title: String,
    pub category: String,
    pub difficulty: String,
    pub points: Option<i64>,
    pub solved: bool,
    pub author: Option<String>,
    pub url: Option<String>,
}

#[async_trait]
pub trait CtfAdapter: Send + Sync {
    fn platform(&self) -> &'static str;

    async fn profile(&self) -> Result<serde_json::Value>;
    /// Full catalog (all challenges + categories + solved ids).
    async fn challenges(&self) -> Result<serde_json::Value>;
    async fn challenge_detail(&self, id: &str) -> Result<serde_json::Value>;
    async fn submit_flag(&self, id: &str, flag: &str) -> Result<serde_json::Value>;
    async fn challenge_solves(&self, id: &str) -> Result<serde_json::Value>;
    async fn unlock_hint(&self, id: &str, hint_id: &str) -> Result<serde_json::Value>;
    async fn download_files(&self, id: &str, dest_dir: &std::path::Path)
        -> Result<serde_json::Value>;
    async fn leaderboard(&self) -> Result<serde_json::Value>;
    async fn announcements(&self) -> Result<serde_json::Value>;
    async fn team(&self) -> Result<serde_json::Value>;
    async fn start_lab(&self, id: &str) -> Result<serde_json::Value>;
    async fn stop_lab(&self, id: &str) -> Result<serde_json::Value>;
    async fn lab_status(&self, id: &str) -> Result<serde_json::Value>;
}

/// Build the right adapter for a CTF entry, auto-detecting the platform when
/// not explicitly configured.
pub async fn build_adapter(
    client: reqwest::Client,
    entry: &CtfEntry,
) -> Result<Arc<dyn CtfAdapter>> {
    let http = CtfHttp::new(
        client,
        &entry.base_url,
        entry.session_cookie.clone(),
        entry.api_token.clone(),
    )?;
    let platform = match entry.platform.as_deref() {
        Some("console") => "console",
        Some("ctfd") => "ctfd",
        Some(other) => return Err(anyhow!("unknown platform '{other}' (use console|ctfd)")),
        None => detect_platform(&http).await?,
    };
    match platform {
        "ctfd" => Ok(Arc::new(CtfdAdapter::new(http))),
        _ => Ok(Arc::new(ConsoleAdapter::new(http, entry.event_slug.clone()))),
    }
}

async fn detect_platform(http: &CtfHttp) -> Result<&'static str> {
    // CTFd: /api/v1/challenges responds with JSON (200/401/403) even when auth is required.
    if let Ok(resp) = http.get("api/v1/challenges").await {
        let is_json = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("json"))
            .unwrap_or(false);
        if is_json && resp.status().as_u16() != 404 {
            return Ok("ctfd");
        }
    }
    // CTF7 console: /console/ redirects to Django allauth /accounts/login/.
    if let Ok(resp) = http.get("console/").await {
        if resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|l| l.starts_with("/accounts/login"))
            .unwrap_or(false)
        {
            return Ok("console");
        }
        let body = resp.text().await.unwrap_or_default();
        if body.contains("csrfmiddlewaretoken") || body.contains("CTF7") {
            return Ok("console");
        }
    }
    Err(anyhow!(
        "could not auto-detect platform for {} — set `platform` to \"console\" or \"ctfd\" via add_ctf",
        http.base_url
    ))
}
