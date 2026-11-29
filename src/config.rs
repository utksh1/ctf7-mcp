use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// One configured CTF instance (URL + credentials).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CtfEntry {
    /// Site origin, e.g. "https://ctf7.com"
    pub base_url: String,
    /// Event slug for console-style platforms, e.g. "black-hat-india"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_slug: Option<String>,
    /// "console" (CTF7 Django), "ctfd", or null/absent = auto-detect
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Raw Cookie header, e.g. "sessionid=abc; csrftoken=xyz"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cookie: Option<String>,
    /// CTFd personal access token (Authorization: Token ...)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(default)]
    pub ctfs: BTreeMap<String, CtfEntry>,
}

impl Config {
    pub fn active_entry(&self) -> Result<(String, CtfEntry)> {
        let name = self
            .active
            .clone()
            .context("No active CTF set. Use the add_ctf / set_active_ctf tools first.")?;
        let entry = self
            .ctfs
            .get(&name)
            .cloned()
            .with_context(|| format!("Active CTF '{name}' exists in config but has no entry"))?;
        Ok((name, entry))
    }
}

/// Resolve the config file path: $CTF_MCP_CONFIG, else ~/.config/ctf-mcp/config.json
pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("CTF_MCP_CONFIG") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config/ctf-mcp/config.json")
}

pub fn load(path: &std::path::Path) -> Config {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => Config::default(),
    }
}

pub fn save(path: &std::path::Path, cfg: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(cfg)?;
    std::fs::write(path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Accept either a raw "name=value; name2=value2" string or a cookie-editor JSON
/// export ([{"name": "sessionid", "value": "..."}, ...]) and normalize to a Cookie header.
pub fn parse_cookie_input(input: &str) -> String {
    let t = input.trim();
    if t.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(t) {
            let pairs: Vec<String> = items
                .iter()
                .filter_map(|v| {
                    let n = v.get("name")?.as_str()?;
                    let val = v.get("value")?.as_str()?;
                    Some(format!("{n}={val}"))
                })
                .collect();
            if !pairs.is_empty() {
                return pairs.join("; ");
            }
        }
    }
    t.to_string()
}
