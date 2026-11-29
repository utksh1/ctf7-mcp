//! MCP tool surface. Every public #[tool] method delegates to the adapter of
//! the currently active CTF; `set_active_ctf` switches the URL/auth at runtime.

use crate::adapter::{build_adapter, CtfAdapter};
use crate::config::{self, Config, CtfEntry};
use anyhow::{Context, Result};
use rmcp::{
    handler::server::wrapper::Parameters,
    schemars, tool, tool_router,
    ServiceExt,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct State {
    pub cfg_path: std::path::PathBuf,
    pub config: RwLock<Config>,
    pub client: reqwest::Client,
}

impl State {
    pub fn new(cfg_path: std::path::PathBuf, cfg: Config) -> Self {
        Self {
            cfg_path,
            config: RwLock::new(cfg),
            client: crate::http::shared_client(),
        }
    }
}

fn tool_json(v: Value) -> String {
    serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
}

fn err_json(e: anyhow::Error) -> rmcp::model::ErrorData {
    rmcp::model::ErrorData::internal_error(e.to_string(), None)
}

/// parameter structs
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct NameParams {
    #[schemars(description = "Name of the CTF profile to activate")]
    pub name: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AddCtfParams {
    #[schemars(description = "Short name/key for this CTF, e.g. 'ctf7'")]
    pub name: String,
    #[schemars(description = "Site origin, e.g. 'https://ctf7.com'")]
    pub base_url: String,
    #[schemars(description = "Event slug for console-style platforms, e.g. 'black-hat-india'")]
    pub event_slug: Option<String>,
    #[schemars(description = "'console' (CTF7 Django) or 'ctfd'; omit to auto-detect")]
    pub platform: Option<String>,
    #[schemars(
        description = "Session cookie: raw 'name=value; name2=value2' header, or a cookie-editor JSON export array"
    )]
    pub session_cookie: Option<String>,
    #[schemars(description = "CTFd personal access token (alternative to session cookie)")]
    pub api_token: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SetCookieParams {
    #[schemars(
        description = "New session cookie: raw 'name=value; name2=value2' or cookie-editor JSON export array"
    )]
    pub cookie: String,
    #[schemars(description = "Which CTF to update; defaults to the active one")]
    pub ctf_name: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ListChallengesParams {
    #[schemars(description = "Filter by category name (case-insensitive substring)")]
    pub category: Option<String>,
    #[schemars(description = "Filter by difficulty (case-insensitive substring)")]
    pub difficulty: Option<String>,
    #[schemars(description = "'all' (default), 'pending', or 'solved'")]
    pub status: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct IdParams {
    #[schemars(description = "Challenge id (UUID on the console platform, numeric on CTFd)")]
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SubmitFlagParams {
    #[schemars(description = "Challenge id")]
    pub id: String,
    #[schemars(description = "The flag string to submit")]
    pub flag: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct HintParams {
    #[schemars(description = "Challenge id")]
    pub id: String,
    #[schemars(description = "Hint id from get_challenge output (hint unlock costs points!)")]
    pub hint_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DownloadParams {
    #[schemars(description = "Challenge id")]
    pub id: String,
    #[schemars(description = "Destination directory; defaults to ~/.ctf-mcp/files/<ctf>/<challenge-id>")]
    pub dest_dir: Option<String>,
}

#[derive(Clone)]
pub struct CtfServer {
    state: Arc<State>,
}

#[tool_router(server_handler)]
impl CtfServer {
    pub fn new(state: Arc<State>) -> Self {
        Self { state }
    }

    fn files_root(&self, ctf_name: &str, id: &str) -> std::path::PathBuf {
        if let Ok(d) = std::env::var("CTF_MCP_FILES_DIR") {
            return std::path::PathBuf::from(d).join(id);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        std::path::PathBuf::from(home)
            .join(".ctf-mcp/files")
            .join(ctf_name)
            .join(id)
    }

    async fn adapter(&self) -> Result<(String, Arc<dyn CtfAdapter>)> {
        let cfg = self.state.config.read().await.clone();
        let (name, entry) = cfg.active_entry()?;
        let adapter = build_adapter(self.state.client.clone(), &entry)
            .await
            .with_context(|| format!("building adapter for CTF '{name}'"))?;
        Ok((name, adapter))
    }

    async fn write_config(&self, cfg: &Config) -> Result<()> {
        config::save(&self.state.cfg_path, cfg)
            .with_context(|| format!("saving config at {}", self.state.cfg_path.display()))
    }

    // ---------------- config tools ----------------

    #[tool(description = "List all configured CTFs with their base URL, platform and auth state, and show which one is active.")]
    pub async fn list_ctfs(&self) -> Result<String, rmcp::model::ErrorData> {
        let cfg = self.state.config.read().await;
        let mut items = Vec::new();
        for (name, e) in &cfg.ctfs {
            items.push(json!({
                "name": name,
                "base_url": e.base_url,
                "event_slug": e.event_slug,
                "platform": e.platform.clone().unwrap_or_else(|| "auto".into()),
                "has_session_cookie": e.session_cookie.is_some(),
                "has_api_token": e.api_token.is_some(),
                "active": cfg.active.as_deref() == Some(name.as_str()),
            }));
        }
        Ok(tool_json(json!({
            "config_path": self.state.cfg_path.display().to_string(),
            "active": cfg.active,
            "ctfs": items,
        })))
    }

    #[tool(description = "Register a new CTF (base URL + optional event slug and auth). Auto-detects the platform (CTF7-style Django console vs CTFd) unless specified. Sets it active if it is the first CTF.")]
    pub async fn add_ctf(&self, Parameters(p): Parameters<AddCtfParams>) -> Result<String, rmcp::model::ErrorData> {
        let mut cfg = self.state.config.read().await.clone();
        let entry = CtfEntry {
            base_url: p.base_url.trim_end_matches('/').to_string(),
            event_slug: p.event_slug,
            platform: p.platform,
            session_cookie: p.session_cookie.as_deref().map(config::parse_cookie_input),
            api_token: p.api_token,
        };
        // validate by building (and auto-detecting) the adapter
        let client = self.state.client.clone();
        let probe = build_adapter(client, &entry).await.map_err(|e| {
            rmcp::model::ErrorData::internal_error(format!("platform check failed: {e:#}"), None)
        })?;
        let detected = probe.platform().to_string();
        let first = cfg.ctfs.is_empty();
        cfg.ctfs.insert(p.name.clone(), entry);
        if first || cfg.active.is_none() {
            cfg.active = Some(p.name.clone());
        }
        self.write_config(&cfg).await.map_err(err_json)?;
        Ok(tool_json(json!({
            "ok": true,
            "name": p.name,
            "detected_platform": detected,
            "active": cfg.active,
        })))
    }

    #[tool(description = "Switch which configured CTF is active (the URL + credentials used by all other tools).")]
    pub async fn set_active_ctf(&self, Parameters(p): Parameters<NameParams>) -> Result<String, rmcp::model::ErrorData> {
        let mut cfg = self.state.config.read().await.clone();
        if !cfg.ctfs.contains_key(&p.name) {
            return Err(rmcp::model::ErrorData::internal_error(
                format!("no CTF named '{}' — use list_ctfs", p.name),
                None,
            ));
        }
        cfg.active = Some(p.name.clone());
        self.write_config(&cfg).await.map_err(err_json)?;
        Ok(tool_json(json!({"ok": true, "active": p.name})))
    }

    #[tool(description = "Refresh the session cookie for a CTF (they expire!). Accepts a raw 'name=value; ...' header or a cookie-editor JSON export array.")]
    pub async fn set_session_cookie(&self, Parameters(p): Parameters<SetCookieParams>) -> Result<String, rmcp::model::ErrorData> {
        let mut cfg = self.state.config.read().await.clone();
        let target = p
            .ctf_name
            .clone()
            .or_else(|| cfg.active.clone())
            .ok_or_else(|| rmcp::model::ErrorData::internal_error("no CTF specified and none active", None))?;
        let entry = cfg
            .ctfs
            .get_mut(&target)
            .ok_or_else(|| rmcp::model::ErrorData::internal_error(format!("no CTF named '{target}'"), None))?;
        entry.session_cookie = Some(config::parse_cookie_input(&p.cookie));
        self.write_config(&cfg).await.map_err(err_json)?;
        Ok(tool_json(json!({"ok": true, "ctf": target, "cookie_updated": true})))
    }

    // ---------------- profile / challenges ----------------

    #[tool(description = "Fetch your user profile on the active CTF (id, username, team, rank).")]
    pub async fn get_profile(&self) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.profile().await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "List all challenges on the active CTF with points, category, difficulty and solved state.")]
    pub async fn list_challenges(
        &self,
        Parameters(p): Parameters<ListChallengesParams>,
    ) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        let v = a.challenges().await.map_err(err_json)?;
        let status = p.status.clone().unwrap_or_else(|| "all".into()).to_lowercase();
        let mut out = Vec::new();
        if let Some(arr) = v.get("challenges").and_then(Value::as_array) {
            for c in arr {
                let solved = c.get("solved").and_then(Value::as_bool).unwrap_or(false);
                if status == "pending" && solved {
                    continue;
                }
                if status == "solved" && !solved {
                    continue;
                }
                let cat = c.get("category").and_then(Value::as_str).unwrap_or_default().to_lowercase();
                let diff = c.get("difficulty").and_then(Value::as_str).unwrap_or_default().to_lowercase();
                if let Some(f) = &p.category {
                    if !cat.contains(&f.to_lowercase()) {
                        continue;
                    }
                }
                if let Some(f) = &p.difficulty {
                    if !diff.contains(&f.to_lowercase()) {
                        continue;
                    }
                }
                out.push(c.clone());
            }
        }
        let mut v = v;
        v["filtered_count"] = json!(out.len());
        v["challenges"] = Value::Array(out);
        Ok(tool_json(v))
    }

    #[tool(description = "Get full details for one challenge: description, points, flag formats, file attachments, hints (with costs), and lab environment info (start URL, status, endpoints).")]
    pub async fn get_challenge(&self, Parameters(p): Parameters<IdParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.challenge_detail(&p.id).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Download a challenge's file attachments to disk and report saved paths.")]
    pub async fn download_challenge_files(
        &self,
        Parameters(p): Parameters<DownloadParams>,
    ) -> Result<String, rmcp::model::ErrorData> {
        let (name, a) = self.adapter().await.map_err(err_json)?;
        let dest = match p.dest_dir {
            Some(d) => std::path::PathBuf::from(d),
            None => self.files_root(&name, &p.id),
        };
        a.download_files(&p.id, &dest).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Submit a flag for a challenge (real side effect — counts as an attempt).")]
    pub async fn submit_flag(&self, Parameters(p): Parameters<SubmitFlagParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.submit_flag(&p.id, &p.flag).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "List solvers of a challenge (who solved it and when).")]
    pub async fn get_challenge_solves(&self, Parameters(p): Parameters<IdParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.challenge_solves(&p.id).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Unlock a paid hint for a challenge (WARNING: hint cost is subtracted from the challenge's points when solved).")]
    pub async fn unlock_hint(&self, Parameters(p): Parameters<HintParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.unlock_hint(&p.id, &p.hint_id).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "List your solved challenges on the active CTF.")]
    pub async fn get_solved_challenges(&self) -> Result<String, rmcp::model::ErrorData> {
        self.filtered_by_solved(true).await.map_err(err_json)
    }

    #[tool(description = "List challenges you have NOT solved yet on the active CTF.")]
    pub async fn get_pending_challenges(&self) -> Result<String, rmcp::model::ErrorData> {
        self.filtered_by_solved(false).await.map_err(err_json)
    }

    // ---------------- event info ----------------

    #[tool(description = "Fetch the event leaderboard/scoreboard.")]
    pub async fn get_leaderboard(&self) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.leaderboard().await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Fetch event announcements/notifications from the organizers.")]
    pub async fn get_announcements(&self) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.announcements().await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Fetch your team info and roster on the active CTF.")]
    pub async fn get_team(&self) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.team().await.map(tool_json).map_err(err_json)
    }

    // ---------------- labs (CTF7 console only) ----------------

    #[tool(description = "Start this challenge's deployable lab environment (CTF7 console platform only). Returns the lab status afterwards.")]
    pub async fn start_lab(&self, Parameters(p): Parameters<IdParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.start_lab(&p.id).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Stop this challenge's lab instance (CTF7 console platform only).")]
    pub async fn stop_lab(&self, Parameters(p): Parameters<IdParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.stop_lab(&p.id).await.map(tool_json).map_err(err_json)
    }

    #[tool(description = "Get the lab environment status for a challenge: running state, flags progress, instance endpoints (CTF7 console platform only).")]
    pub async fn get_lab_status(&self, Parameters(p): Parameters<IdParams>) -> Result<String, rmcp::model::ErrorData> {
        let (_, a) = self.adapter().await.map_err(err_json)?;
        a.lab_status(&p.id).await.map(tool_json).map_err(err_json)
    }
}

impl CtfServer {
    async fn filtered_by_solved(&self, solved: bool) -> Result<String> {
        let (_, a) = self.adapter().await?;
        let v = a.challenges().await?;
        let out: Vec<Value> = v
            .get("challenges")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|c| c.get("solved").and_then(Value::as_bool).unwrap_or(false) == solved)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(tool_json(json!({
            "platform": a.platform(),
            "filter": if solved { "solved" } else { "pending" },
            "count": out.len(),
            "challenges": out,
        })))
    }
}

pub async fn run(state: Arc<State>) -> Result<()> {
    let server = CtfServer::new(state);
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .context("serving MCP over stdio")?;
    running.waiting().await?;
    Ok(())
}
