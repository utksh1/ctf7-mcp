//! Adapter for CTFd-based platforms (the standard /api/v1 surface).
//!
//! Auth: personal access token (`Authorization: Token ...`) when configured,
//! otherwise session cookie + CSRF nonce (`CSRF-Token` header on POSTs,
//! nonce scraped from any HTML page: `var csrfNonce = "..."`).

use crate::adapter::CtfAdapter;
use crate::http::CtfHttp;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use tokio::sync::Mutex;

pub struct CtfdAdapter {
    http: CtfHttp,
    nonce: Mutex<Option<String>>,
}

impl CtfdAdapter {
    pub fn new(http: CtfHttp) -> Self {
        Self {
            http,
            nonce: Mutex::new(None),
        }
    }

    fn data<'a>(v: &'a Value) -> &'a Value {
        v.get("data").unwrap_or(v)
    }

    async fn csrf_nonce(&self) -> Result<String> {
        if let Some(n) = self.nonce.lock().await.clone() {
            return Ok(n);
        }
        // nonce appears in any rendered page
        for page in ["", "challenges", "scoreboard"] {
            let url = if page.is_empty() { "".to_string() } else { page.to_string() };
            if let Ok(html) = self.http.get_text(&url).await {
                if let Some(n) = Regex::new(r#"csrfNonce\s*[:=]\s*"([0-9a-fA-F]{8,})"#)
                    .ok()
                    .and_then(|re| re.captures(&html))
                    .map(|c| c[1].to_string())
                {
                    *self.nonce.lock().await = Some(n.clone());
                    return Ok(n);
                }
            }
        }
        Err(anyhow!(
            "no CSRF nonce found (page did not render a logged-in CTFd session) — set an api_token for this CTF instead"
        ))
    }

    async fn api_get(&self, path: &str) -> Result<Value> {
        let body = self.http.get_text(path).await?;
        Ok(serde_json::from_str(&body)?)
    }

    async fn api_post(&self, path: &str, payload: Value) -> Result<Value> {
        let mut headers: Vec<(String, String)> = Vec::new();
        if self.http.api_token.is_none() {
            headers.push(("CSRF-Token".into(), self.csrf_nonce().await?));
        }
        let resp = self.http.post_json(path, payload, &headers).await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        let v: Value = serde_json::from_str(&body).unwrap_or(json!({"raw": body}));
        if !(200..300).contains(&status) {
            return Err(anyhow!("CTFd API {path} -> HTTP {status}: {v}"));
        }
        Ok(v)
    }

    async fn solved_challenge_ids(&self) -> Result<Vec<Value>> {
        let mut ids = Vec::new();
        if let Ok(v) = self.api_get("api/v1/users/me/solves").await {
            if let Some(arr) = Self::data(&v).as_array() {
                ids.extend(arr.iter().map(|s| s.get("challenge_id").cloned().unwrap_or(Value::Null)));
            }
        }
        if let Ok(v) = self.api_get("api/v1/teams/me/solves").await {
            if let Some(arr) = Self::data(&v).as_array() {
                ids.extend(arr.iter().map(|s| s.get("challenge_id").cloned().unwrap_or(Value::Null)));
            }
        }
        Ok(ids)
    }
}

#[async_trait]
impl CtfAdapter for CtfdAdapter {
    fn platform(&self) -> &'static str {
        "ctfd"
    }

    async fn profile(&self) -> Result<Value> {
        let v = self.api_get("api/v1/users/me").await?;
        Ok(json!({"platform": "ctfd", "profile": Self::data(&v)}))
    }

    async fn challenges(&self) -> Result<Value> {
        let v = self.api_get("api/v1/challenges").await?;
        let solved = self.solved_challenge_ids().await?;
        let mut out = Vec::new();
        if let Some(arr) = Self::data(&v).as_array() {
            for c in arr {
                let id = c.get("id").cloned().unwrap_or(Value::Null);
                out.push(json!({
                    "id": id,
                    "title": c.get("name"),
                    "category": c.get("category"),
                    "difficulty": c.get("difficulty"),
                    "points": c.get("value"),
                    "solved": solved.contains(&id),
                    "type": c.get("type"),
                    "author": c.get("author"),
                }));
            }
        }
        Ok(json!({
            "platform": "ctfd",
            "solved_count": solved.len(),
            "total": out.len(),
            "challenges": out,
        }))
    }

    async fn challenge_detail(&self, id: &str) -> Result<Value> {
        let v = self.api_get(&format!("api/v1/challenges/{id}")).await?;
        let detail = Self::data(&v).clone();
        let mut out = json!({"id": id, "platform": "ctfd", "detail": detail});
        if let Ok(h) = self.api_get(&format!("api/v1/challenges/{id}/hints")).await {
            out["hints"] = Self::data(&h).clone();
        }
        if let Ok(s) = self.api_get(&format!("api/v1/challenges/{id}/solves")).await {
            out["solves"] = Self::data(&s).clone();
        }
        Ok(out)
    }

    async fn submit_flag(&self, id: &str, flag: &str) -> Result<Value> {
        let cid: i64 = id
            .parse()
            .map_err(|_| anyhow!("CTFd challenge ids are numeric, got '{id}'"))?;
        let v = self
            .api_post(
                "api/v1/challenges/attempt",
                json!({"challenge_id": cid, "submission": flag}),
            )
            .await?;
        Ok(json!({
            "verdict": Self::data(&v).get("status").cloned().unwrap_or(Value::Null),
            "response": v,
        }))
    }

    async fn challenge_solves(&self, id: &str) -> Result<Value> {
        let v = self.api_get(&format!("api/v1/challenges/{id}/solves")).await?;
        Ok(json!({"challenge": id, "solves": Self::data(&v)}))
    }

    async fn unlock_hint(&self, id: &str, hint_id: &str) -> Result<Value> {
        let hid: i64 = hint_id
            .parse()
            .map_err(|_| anyhow!("CTFd hint ids are numeric, got '{hint_id}'"))?;
        let v = self.api_post("api/v1/unlocks", json!({"target": hid})).await?;
        Ok(json!({"unlocked_hint": id, "response": v}))
    }

    async fn download_files(&self, id: &str, dest_dir: &Path) -> Result<Value> {
        let v = self
            .api_get(&format!("api/v1/challenges/{id}/files"))
            .await?;
        std::fs::create_dir_all(dest_dir)?;
        let mut saved = Vec::new();
        if let Some(arr) = Self::data(&v).as_array() {
            for f in arr {
                let url = f.get("url").and_then(Value::as_str).unwrap_or_default().to_string();
                if url.is_empty() {
                    continue;
                }
                let clean = url.split('#').next().unwrap_or(&url).to_string();
                let name = f
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        clean.rsplit('/').next().unwrap_or("file").to_string()
                    });
                let (status, bytes) = self.http.get_bytes(&clean).await?;
                let out_path = dest_dir.join(name.replace(['/', '\\'], "_"));
                if status.is_success() {
                    std::fs::write(&out_path, &bytes)?;
                }
                let path_val = if status.is_success() {
                    json!(out_path.display().to_string())
                } else {
                    Value::Null
                };
                saved.push(json!({
                    "url": url,
                    "path": path_val,
                    "http_status": status.as_u16(),
                    "bytes": if status.is_success() { bytes.len() } else { 0 },
                }));
            }
        }
        Ok(json!({"challenge": id, "dest": dest_dir.display().to_string(), "files": saved}))
    }

    async fn leaderboard(&self) -> Result<Value> {
        let v = self.api_get("api/v1/scoreboard?view=1").await?;
        Ok(json!({"platform": "ctfd", "scoreboard": Self::data(&v)}))
    }

    async fn announcements(&self) -> Result<Value> {
        let v = self.api_get("api/v1/notifications").await?;
        Ok(json!({"platform": "ctfd", "notifications": Self::data(&v)}))
    }

    async fn team(&self) -> Result<Value> {
        let v = self.api_get("api/v1/teams/me").await?;
        Ok(json!({"platform": "ctfd", "team": Self::data(&v)}))
    }

    async fn start_lab(&self, _id: &str) -> Result<Value> {
        Err(anyhow!("lab environments are not supported on CTFd"))
    }
    async fn stop_lab(&self, _id: &str) -> Result<Value> {
        Err(anyhow!("lab environments are not supported on CTFd"))
    }
    async fn lab_status(&self, _id: &str) -> Result<Value> {
        Err(anyhow!("lab environments are not supported on CTFd"))
    }
}
