//! Adapter for the CTF7 Django "console" platform.
//!
//! Endpoint map (discovered from https://ctf7.com, event = black-hat-india):
//! - GET  /console/event/{event}/challenges/data/                      -> JSON catalog
//! - GET  /console/event/{event}/challenges/{uuid}/                    -> detail HTML
//! - POST /console/event/{event}/jeopardy/challenge/{uuid}/solve/      -> flag submit (multipart, flag=)
//! - POST /console/event/{event}/challenges/{uuid}/                    -> hint unlock (hint_id=)
//! - GET  /console/event/{event}/challenges/{uuid}/solves/             -> solvers page
//! - POST /console/event/{event}/labs/start/{lab_uuid}/?next=...       -> start lab instance
//! - GET  /console/event/{event}/labs/                                 -> labs list
//! - GET  /console/event/{event}/leaderboard/sse/                      -> leaderboard (SSE live: .../sse/live/)
//! - GET  /console/event/{event}/announcements/, /teams/myteam/, /missions/, /writeups/
//! - GET  /accounts/profile/                                           -> user profile
//! Auth: sessionid cookie + Django CSRF (csrfmiddlewaretoken / X-CSRFToken, Referer required).

use crate::adapter::CtfAdapter;
use crate::http::CtfHttp;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::{json, Value};
use std::path::Path;

pub struct ConsoleAdapter {
    http: CtfHttp,
    event: String,
}

impl ConsoleAdapter {
    pub fn new(http: CtfHttp, event_slug: Option<String>) -> Self {
        Self {
            http,
            event: event_slug.unwrap_or_default(),
        }
    }

    fn chal_path(&self, id: &str) -> String {
        format!("console/event/{}/challenges/{}/", self.event, id)
    }

    fn data_path(&self) -> String {
        format!("console/event/{}/challenges/data/", self.event)
    }

    async fn catalog(&self) -> Result<Value> {
        let body = self.http.get_text(&self.data_path()).await?;
        Ok(serde_json::from_str(&body)?)
    }

    async fn csrf_from_page(&self, html: &str) -> Result<String> {
        extract_csrf(html).ok_or_else(|| anyhow!("no CSRF token found on page"))
    }
}

fn extract_csrf(html: &str) -> Option<String> {
    // 1) hidden input
    let doc = Html::parse_document(html);
    let sel = Selector::parse("input[name=csrfmiddlewaretoken]").ok()?;
    if let Some(v) = doc.select(&sel).next() {
        let val = v.value().attr("value").unwrap_or_default();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    // 2) data-csrf attribute
    let sel = Selector::parse("[data-csrf]").ok()?;
    if let Some(v) = doc.select(&sel).next() {
        let val = v.value().attr("data-csrf").unwrap_or_default();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    // 3) meta tag
    let sel = Selector::parse("meta[name=csrf-token]").ok()?;
    if let Some(v) = doc.select(&sel).next() {
        let val = v.value().attr("content").unwrap_or_default();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    None
}

fn text(el: scraper::ElementRef) -> String {
    let t: String = el.text().collect::<String>();
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_card_body_by_header<'a>(doc: &'a Html, header_text: &str) -> Option<scraper::ElementRef<'a>> {
    let sel = Selector::parse(".card-header").ok()?;
    for h in doc.select(&sel) {
        if text(h).contains(header_text) {
            // card-header is typically a direct child of .card
            if let Some(card) = h.parent().and_then(|p| scraper::ElementRef::wrap(p)) {
                let body_sel = Selector::parse(".card-body").ok()?;
                if let Some(body) = card.select(&body_sel).next() {
                    return Some(body);
                }
            }
        }
    }
    None
}

fn collect_alerts(doc: &Html) -> Vec<String> {
    let mut out = Vec::new();
    for sel_str in [".alert", "[role=alert]", ".toast-body"] {
        if let Ok(sel) = Selector::parse(sel_str) {
            for el in doc.select(&sel) {
                let t = text(el);
                if !t.is_empty() && !out.contains(&t) {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// Generic table parser: returns [{headers:[..], rows:[[..],..]}, ...]
fn parse_tables(doc: &Html) -> Vec<Value> {
    let mut tables = Vec::new();
    let tsel = Selector::parse("table").unwrap();
    for t in doc.select(&tsel) {
        let hsel = Selector::parse("thead th, thead td").unwrap();
        let headers: Vec<String> = t.select(&hsel).map(text).collect();
        let rsel = Selector::parse("tbody tr").unwrap();
        let rows: Vec<Value> = t
            .select(&rsel)
            .map(|tr| {
                let csel = Selector::parse("th, td").unwrap();
                Value::Array(tr.select(&csel).map(text).map(Value::String).collect())
            })
            .collect();
        if !headers.is_empty() || !rows.is_empty() {
            tables.push(json!({"headers": headers, "rows": rows}));
        }
    }
    tables
}

fn file_like_urls(doc: &Html) -> Vec<(String, String)> {
    let sel = Selector::parse("a[href]").unwrap();
    let mut out: Vec<(String, String)> = Vec::new();
    let exts = [
        ".zip", ".7z", ".rar", ".tar.gz", ".tgz", ".tar", ".gz", ".bz2", ".xz", ".pdf", ".pcap",
        ".pcapng", ".txt", ".log", ".py", ".elf", ".exe", ".bin", ".jpg", ".jpeg", ".png", ".gif",
        ".mp3", ".wav", ".mp4", ".iso", ".img", ".vmdk", ".ova", ".dll", ".so", ".apk",
    ];
    for a in doc.select(&sel) {
        let href = a.value().attr("href").unwrap_or_default();
        let lower = href.to_lowercase();
        let under_media = lower.contains("/media/challenge/files/")
            || lower.contains("/media/challenges/")
            || lower.contains("/challenge_files/");
        let has_ext = exts.iter().any(|e| lower.split('?').next().unwrap_or("").ends_with(e));
        if under_media || has_ext {
            let name = href.rsplit('/').next().unwrap_or("file").split('?').next().unwrap_or("file");
            if !out.iter().any(|(u, _)| u == href) {
                out.push((href.to_string(), name.to_string()));
            }
        }
    }
    out
}

fn parse_lab_panel(doc: &Html) -> Value {
    let sel = Selector::parse("section.lab-panel").unwrap();
    let Some(panel) = doc.select(&sel).next() else {
        return json!({"has_lab": false});
    };
    let panel_text = text(panel);
    let html_frag: String = panel.inner_html();
    let form_sel = Selector::parse("form").unwrap();
    let mut actions: Vec<Value> = Vec::new();
    let mut start_url = None;
    for f in panel.select(&form_sel) {
        let act = f.value().attr("action").unwrap_or_default().to_string();
        if act.contains("/labs/") {
            actions.push(json!({"type": "form", "action": act, "text": text(f)}));
            if act.contains("/labs/start/") {
                start_url = Some(act.clone());
            }
        }
    }
    let a_sel = Selector::parse("a[href]").unwrap();
    for a in panel.select(&a_sel) {
        let href = a.value().attr("href").unwrap_or_default().to_string();
        if href.contains("/labs/") || href.starts_with("http") {
            actions.push(json!({"type": "link", "href": href, "text": text(a)}));
        }
    }
    let flags_progress = Regex::new(r"Flags:\s*(\d+)\s*/\s*(\d+)")
        .ok()
        .and_then(|re| re.captures(&panel_text))
        .map(|c| format!("{}/{}", &c[1], &c[2]));
    let active_labs = Regex::new(r"Active labs:\s*(\d+)\s*\|\s*Total:\s*(\d+)")
        .ok()
        .and_then(|re| re.captures(&panel_text))
        .map(|c| json!({"active": c[1].parse::<i64>().unwrap_or(0), "total": c[2].parse::<i64>().unwrap_or(0)}));
    let lab_id = start_url
        .as_deref()
        .and_then(|u| Regex::new(r"labs/start/([0-9a-f-]{36})").ok()?.captures(u))
        .map(|c| c[1].to_string());
    // instance endpoint URLs (e.g. http://host:port) shown when a lab is running
    let endpoint_urls: Vec<String> = Regex::new(r#"https?://[^\s<"']{4,120}"#)
        .ok()
        .map(|re| {
            re.find_iter(&html_frag)
                .map(|m| m.as_str().to_string())
                .filter(|u| !u.contains("ctf7.com") && !u.contains("lordicon"))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "has_lab": true,
        "lab_id": lab_id,
        "start_url": start_url,
        "flags_progress": flags_progress,
        "capacity": active_labs,
        "actions": actions,
        "endpoint_urls": endpoint_urls,
        "summary": panel_text,
    })
}

fn parse_hints(doc: &Html) -> Value {
    let mut unused: Vec<Value> = Vec::new();
    let used_text: Vec<String> = Vec::new();
    // unlock triggers rendered when hints are enabled
    let sel = Selector::parse("[data-hint-id]").unwrap();
    for el in doc.select(&sel) {
        let id = el.value().attr("data-hint-id").unwrap_or_default().to_string();
        if id.is_empty() {
            continue;
        }
        // container text holds "Hint N" and "Cost: X points"
        let mut container = None;
        let mut cur: Option<scraper::ElementRef> = Some(el);
        for _ in 0..4 {
            let node = match cur {
                Some(c) => c.parent(),
                None => break,
            };
            match node.and_then(scraper::ElementRef::wrap) {
                Some(p) => {
                    let t = text(p);
                    if t.contains("Cost:") || t.contains("Hint ") {
                        container = Some(t);
                        break;
                    }
                    cur = Some(p);
                }
                None => break,
            }
        }
        let t = container.unwrap_or_default();
        let cost = Regex::new(r"Cost:\s*(\d+)\s*points")
            .ok()
            .and_then(|re| re.captures(&t))
            .and_then(|c| c[1].parse::<i64>().ok());
        let title = {
            let te = text(el);
            if te.is_empty() {
                t.lines().next().unwrap_or("").to_string()
            } else {
                te
            }
        };
        unused.push(json!({"id": id, "title": title, "cost": cost}));
    }
    let disabled = doc
        .root_element()
        .text()
        .collect::<String>()
        .contains("Hints disabled");
    json!({
        "disabled": disabled,
        "used": used_text,
        "unused": unused,
    })
}

#[async_trait]
impl CtfAdapter for ConsoleAdapter {
    fn platform(&self) -> &'static str {
        "console"
    }

    async fn profile(&self) -> Result<Value> {
        let html = self.http.get_text("accounts/profile/").await?;
        let doc = Html::parse_document(&html);
        let user_id = Regex::new(r"userId\s*=\s*(\d+)")
            .ok()
            .and_then(|re| re.captures(&html))
            .map(|c| c[1].to_string());
        let name_sel = Selector::parse(".user-name-text").unwrap();
        let name = doc
            .select(&name_sel)
            .next()
            .map(text)
            .unwrap_or_default();
        let rank_sel = Selector::parse(".user-name-sub-text").unwrap();
        let rank = doc
            .select(&rank_sel)
            .next()
            .map(text)
            .unwrap_or_default();
        let user_link = Regex::new(r#"href="[^"]*/user/([^"/]+)/""#)
            .ok()
            .and_then(|re| re.captures(&html))
            .map(|c| c[1].to_string());
        let avatar = Selector::parse("img[src*=avatars]").unwrap();
        let avatar_url = doc
            .select(&avatar)
            .next()
            .and_then(|i| i.value().attr("src").map(str::to_string));
        let team = Regex::new(r"Team\s*:\s*(?:</[^>]+>\s*)*([A-Za-z0-9_. -]{1,60})")
            .ok()
            .and_then(|re| re.captures(&html))
            .map(|c| c[1].trim().to_string());
        Ok(json!({
            "platform": "console",
            "user_id": user_id,
            "username": user_link,
            "name": name,
            "rank": rank,
            "team": team,
            "avatar": avatar_url,
        }))
    }

    async fn challenges(&self) -> Result<Value> {
        let v = self.catalog().await?;
        let points_map = v.get("points").and_then(Value::as_object);
        let solved_ids: Vec<&str> = v
            .get("solved_ids")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let mut out = Vec::new();
        if let Some(chals) = v.get("challenges").and_then(Value::as_array) {
            for c in chals {
                let id = c.get("id").and_then(Value::as_str).unwrap_or_default();
                let pts = points_map
                    .and_then(|m| m.get(id))
                    .and_then(|p| p.as_array())
                    .and_then(|a| a.first())
                    .and_then(Value::as_i64);
                out.push(json!({
                    "id": id,
                    "title": c.get("title"),
                    "category": c.get("category_name"),
                    "difficulty": c.get("difficulty_display"),
                    "points": pts,
                    "solved": solved_ids.contains(&id),
                    "author": c.get("author_name"),
                    "url": c.get("url"),
                }));
            }
        }
        Ok(json!({
            "platform": "console",
            "event": self.event,
            "event_started": v.get("event_started"),
            "catalog_version": v.get("catalog_version"),
            "categories": v.get("categories"),
            "solved_count": solved_ids.len(),
            "total": out.len(),
            "challenges": out,
        }))
    }

    async fn challenge_detail(&self, id: &str) -> Result<Value> {
        // fetch everything first; scraping runs without awaits in between
        let cat = self.catalog().await?;
        let path = self.chal_path(id);
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        let page_title = Selector::parse("title")
            .ok()
            .and_then(|s| doc.select(&s).next())
            .map(|t| text(t))
            .unwrap_or_default();
        let (description, description_text) =
            find_card_body_by_header(&doc, "Challenge Description")
                .map(|b| (b.inner_html(), text(b)))
                .unwrap_or_default();
        // flag format spans: a paragraph mentions "following format(s)" and the
        // format examples are rendered as spans in the same card
        let mut flag_formats: Vec<String> = Vec::new();
        {
            let p_sel = Selector::parse("p").unwrap();
            let span_sel = Selector::parse("span").unwrap();
            for p_el in doc.select(&p_sel) {
                if text(p_el).contains("following format") {
                    if let Some(wrap) = p_el.parent().and_then(scraper::ElementRef::wrap) {
                        for sp in wrap.select(&span_sel) {
                            let t = text(sp);
                            if t.contains('{') && !flag_formats.contains(&t) {
                                flag_formats.push(t);
                            }
                        }
                    }
                }
            }
        }
        let solve_endpoint = {
            let fsel = Selector::parse("form").unwrap();
            let mut found = None;
            for f in doc.select(&fsel) {
                let act = f.value().attr("action").unwrap_or_default();
                if act.contains("/solve/") {
                    found = Some(act.to_string());
                    break;
                }
            }
            found
        };
        // points from catalog
        let points = cat
            .get("points")
            .and_then(Value::as_object)
            .and_then(|m| m.get(id))
            .and_then(|p| p.as_array())
            .and_then(|a| a.first())
            .and_then(Value::as_i64);
        let meta = cat
            .get("challenges")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|c| c.get("id").and_then(Value::as_str) == Some(id)))
            .cloned()
            .unwrap_or(Value::Null);
        let solved_ids: Vec<&str> = cat
            .get("solved_ids")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        Ok(json!({
            "id": id,
            "url": path,
            "page_title": page_title,
            "meta": meta,
            "points": points,
            "solved": solved_ids.contains(&id),
            "description_html": description,
            "description_text": description_text,
            "flag_formats": flag_formats,
            "files": file_like_urls(&doc).iter().map(|(u, n)| json!({"url": u, "name": n})).collect::<Vec<_>>(),
            "hints": parse_hints(&doc),
            "lab": parse_lab_panel(&doc),
            "solve_endpoint": solve_endpoint,
            "csrf_token": extract_csrf(&html),
        }))
    }

    async fn submit_flag(&self, id: &str, flag: &str) -> Result<Value> {
        let path = self.chal_path(id);
        let html = self.http.get_text(&path).await?;
        let csrf = self.csrf_from_page(&html).await?;
        // scope the DOM so it is dropped before the POST await
        let solve_url = {
            let doc = Html::parse_document(&html);
            let fsel = Selector::parse("form").unwrap();
            let mut found = None;
            for f in doc.select(&fsel) {
                let act = f.value().attr("action").unwrap_or_default();
                if act.contains("/solve/") {
                    found = Some(act.to_string());
                    break;
                }
            }
            found.ok_or_else(|| anyhow!("no solve form on challenge page (event not started or already solved?)"))?
        };
        let resp = self
            .http
            .post_multipart(&solve_url, &[
                ("csrfmiddlewaretoken".into(), csrf),
                ("flag".into(), flag.into()),
            ])
            .await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        let final_doc = Html::parse_document(&body);
        let alerts = collect_alerts(&final_doc);
        let joined = alerts.join(" ").to_lowercase();
        let verdict = if joined.contains("correct") || joined.contains("congrat") || joined.contains("successfully") {
            "correct (check alerts)"
        } else if joined.contains("incorrect") || joined.contains("wrong") {
            "incorrect"
        } else if joined.contains("already") {
            "already solved"
        } else {
            "unknown — inspect alerts"
        };
        Ok(json!({
            "http_status": status,
            "verdict": verdict,
            "alerts": alerts,
        }))
    }

    async fn challenge_solves(&self, id: &str) -> Result<Value> {
        let path = format!("{}solves/", self.chal_path(id));
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        let tables = parse_tables(&doc);
        let page_title = Selector::parse("title")
            .ok()
            .and_then(|s| doc.select(&s).next())
            .map(|t| text(t))
            .unwrap_or_default();
        Ok(json!({"challenge": id, "page": page_title, "tables": tables}))
    }

    async fn unlock_hint(&self, id: &str, hint_id: &str) -> Result<Value> {
        let path = self.chal_path(id);
        let html = self.http.get_text(&path).await?;
        let csrf = self.csrf_from_page(&html).await?;
        let resp = self
            .http
            .post_form(&path, &[
                ("csrfmiddlewaretoken".into(), csrf),
                ("hint_id".into(), hint_id.into()),
            ])
            .await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        let alerts = collect_alerts(&Html::parse_document(&body));
        Ok(json!({"http_status": status, "alerts": alerts, "note": "hint cost is subtracted from challenge points on solve"}))
    }

    async fn download_files(&self, id: &str, dest_dir: &Path) -> Result<Value> {
        let detail = self.challenge_detail(id).await?;
        let files: Vec<(String, String)> = detail
            .get("files")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|f| {
                        Some((
                            f.get("url")?.as_str()?.to_string(),
                            f.get("name")?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        std::fs::create_dir_all(dest_dir)?;
        let mut saved = Vec::new();
        for (url, name) in files {
            let (status, bytes) = self.http.get_bytes(&url).await?;
            let safe_name: String = name
                .chars()
                .map(|c| if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
                .collect();
            let out_path = dest_dir.join(&safe_name);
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
        Ok(json!({"challenge": id, "dest": dest_dir.display().to_string(), "files": saved}))
    }

    async fn leaderboard(&self) -> Result<Value> {
        let path = format!("console/event/{}/leaderboard/sse/", self.event);
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        let tables = parse_tables(&doc);
        Ok(json!({
            "event": self.event,
            "tables": tables,
            "note": "live updates stream at console/event/{e}/leaderboard/sse/live/ (SSE)"
        }))
    }

    async fn announcements(&self) -> Result<Value> {
        let path = format!("console/event/{}/announcements/", self.event);
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        let card_sel = Selector::parse(".card-body").unwrap();
        let skip = ["Official updates", "Cookie", "Proudly Indian"];
        let mut items = Vec::new();
        for c in doc.select(&card_sel) {
            let t = text(c);
            if t.is_empty() || skip.iter().any(|s| t.contains(s)) {
                continue;
            }
            items.push(t);
        }
        Ok(json!({"event": self.event, "announcements": items}))
    }

    async fn team(&self) -> Result<Value> {
        let path = format!("console/event/{}/teams/myteam/", self.event);
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        let handle_re = Regex::new(r"@([A-Za-z0-9_.-]{1,40})").ok();
        let li_sel = Selector::parse("li").unwrap();
        let stat_sel = Selector::parse("[class*=member-stat]").unwrap();
        let mut members = Vec::new();
        for li in doc.select(&li_sel) {
            let li_text = text(li);
            if !li_text.contains('@') {
                continue;
            }
            let Some(re) = &handle_re else { continue };
            let Some(h) = re.captures(&li_text) else { continue };
            let handle = format!("@{}", &h[1]);
            if members
                .iter()
                .any(|x: &Value| x.get("handle").and_then(Value::as_str) == Some(&handle))
            {
                continue;
            }
            let li_html = li.inner_html();
            let leader = li_html.contains("Team leader") || li_html.contains("ri-vip-crown");
            let stats: Vec<i64> = li
                .select(&stat_sel)
                .filter_map(|s| text(s).parse::<i64>().ok())
                .collect();
            members.push(json!({
                "handle": handle,
                "team_leader": leader,
                "stats": stats,
            }));
        }
        let tables = parse_tables(&doc);
        Ok(json!({"event": self.event, "members": members, "tables": tables}))
    }

    async fn start_lab(&self, id: &str) -> Result<Value> {
        let detail = self.challenge_detail(id).await?;
        let lab = detail.get("lab").cloned().unwrap_or(Value::Null);
        let start_url = lab
            .get("start_url")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("challenge has no lab start form"))?;
        let csrf = detail
            .get("csrf_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("no CSRF token on challenge page"))?
            .to_string();
        let resp = self
            .http
            .post_form(start_url, &[("csrfmiddlewaretoken".into(), csrf)])
            .await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        let alerts = collect_alerts(&Html::parse_document(&body));
        let lab_after = parse_lab_panel(&Html::parse_document(&body));
        Ok(json!({"http_status": status, "alerts": alerts, "lab": lab_after}))
    }

    async fn stop_lab(&self, id: &str) -> Result<Value> {
        // look for a stop/terminate/restart action on the challenge page or labs page
        let detail = self.challenge_detail(id).await?;
        let lab = detail.get("lab").cloned().unwrap_or(Value::Null);
        let csrf = detail
            .get("csrf_token")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut candidates: Vec<String> = Vec::new();
        if let Some(actions) = lab.get("actions").and_then(Value::as_array) {
            for a in actions {
                if let Some(u) = a.get("action").and_then(Value::as_str) {
                    candidates.push(u.to_string());
                }
                if let Some(h) = a.get("href").and_then(Value::as_str) {
                    candidates.push(h.to_string());
                }
            }
        }
        let stop = candidates.into_iter().find(|u| {
            let l = u.to_lowercase();
            ["stop", "terminate", "destroy", "restart"].iter().any(|k| l.contains(k))
        });
        match stop {
            Some(url) => {
                let resp = self
                    .http
                    .post_form(&url, &[("csrfmiddlewaretoken".into(), csrf)])
                    .await?;
                let status = resp.status().as_u16();
                let body = resp.text().await?;
                Ok(json!({
                    "http_status": status,
                    "alerts": collect_alerts(&Html::parse_document(&body)),
                    "lab": parse_lab_panel(&Html::parse_document(&body)),
                }))
            }
            None => Err(anyhow!(
                "no stop/terminate action found on the lab panel — check `get_challenge` lab.actions for available ops (start_url={:?})",
                lab.get("start_url").and_then(Value::as_str).unwrap_or_default()
            )),
        }
    }

    async fn lab_status(&self, id: &str) -> Result<Value> {
        let path = self.chal_path(id);
        let html = self.http.get_text(&path).await?;
        let doc = Html::parse_document(&html);
        Ok(parse_lab_panel(&doc))
    }
}
