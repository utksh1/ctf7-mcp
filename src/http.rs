use anyhow::{anyhow, Context, Result};
use reqwest::redirect::Policy as RedirectPolicy;
use std::time::Duration;
use url::Url;

/// Shared HTTP helper that carries the configured session cookie for the
/// active CTF's host and handles redirects manually so the cookie/CSRF
/// headers survive same-host redirects.
pub struct CtfHttp {
    pub client: reqwest::Client,
    pub base_url: Url,
    pub cookie_header: Option<String>,
    pub api_token: Option<String>,
}

impl CtfHttp {
    pub fn new(
        client: reqwest::Client,
        base_url: &str,
        cookie_header: Option<String>,
        api_token: Option<String>,
    ) -> Result<Self> {
        let base_url = Url::parse(base_url).context("invalid base_url")?;
        Ok(Self {
            client,
            base_url,
            cookie_header,
            api_token,
        })
    }

    fn same_host(&self, url: &Url) -> bool {
        url.host_str() == self.base_url.host_str()
    }

    fn apply_auth(&self, url: &Url, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let rb = rb.header("User-Agent", "ctf-mcp/0.1 (MCP CTF assistant)");
        let rb = if let Some(c) = &self.cookie_header {
            if self.same_host(url) {
                rb.header("Cookie", c.clone())
            } else {
                rb
            }
        } else {
            rb
        };
        if let Some(t) = &self.api_token {
            rb.header("Authorization", format!("Token {t}"))
        } else {
            rb
        }
    }

    /// GET with manual redirect following (up to 8 hops).
    pub async fn get(&self, target: &str) -> Result<reqwest::Response> {
        let mut url = self.resolve(target)?;
        for _ in 0..8 {
            let rb = self.apply_auth(&url, self.client.get(url.clone()));
            let resp = rb.send().await?;
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("redirect without Location header"))?;
                url = url.join(loc)?;
                continue;
            }
            return Ok(resp);
        }
        Err(anyhow!("too many redirects"))
    }

    pub async fn get_text(&self, target: &str) -> Result<String> {
        let resp = self.get(target).await?;
        let status = resp.status();
        let body = resp.text().await?;
        if status.is_client_error() || status.is_server_error() {
            return Err(anyhow!("HTTP {status} fetching {target}: {}", summarize(&body, 300)));
        }
        Ok(body)
    }

    pub async fn get_bytes(&self, target: &str) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        let resp = self.get(target).await?;
        let status = resp.status();
        let bytes = resp.bytes().await?.to_vec();
        Ok((status, bytes))
    }

    /// POST urlencoded form with Django-style CSRF headers attached.
    /// `form` must already include the csrfmiddlewaretoken field.
    pub async fn post_form(
        &self,
        target: &str,
        form: &[(String, String)],
    ) -> Result<reqwest::Response> {
        let url = self.resolve(target)?;
        let referer = self.base_url.to_string();
        let rb = self.apply_auth(&url, self.client.post(url.clone()))
            .header("Referer", &referer)
            .header("Origin", &format!("{}://{}", self.base_url.scheme(), self.base_url.host_str().unwrap_or_default()))
            .header("X-CSRFToken", form.iter().find(|(k, _)| k == "csrfmiddlewaretoken").map(|(_, v)| v.clone()).unwrap_or_default())
            .header("X-Requested-With", "XMLHttpRequest")
            .form(form);
        self.follow_post_redirects(rb, &url).await
    }

    /// POST multipart/form-data (used by the CTF7 solve form which declares
    /// enctype="multipart/form-data"). Django parses both encodings into request.POST.
    pub async fn post_multipart(
        &self,
        target: &str,
        fields: &[(String, String)],
    ) -> Result<reqwest::Response> {
        let url = self.resolve(target)?;
        let referer = self.base_url.to_string();
        let mut mp = reqwest::multipart::Form::new();
        for (k, v) in fields {
            mp = mp.text(k.clone(), v.clone());
        }
        let rb = self.apply_auth(&url, self.client.post(url.clone()))
            .header("Referer", &referer)
            .header("X-CSRFToken", fields.iter().find(|(k, _)| k == "csrfmiddlewaretoken").map(|(_, v)| v.clone()).unwrap_or_default())
            .multipart(mp);
        self.follow_post_redirects(rb, &url).await
    }

    /// POST JSON body (CTFd API). `headers` allows e.g. CSRF-Token.
    pub async fn post_json(
        &self,
        target: &str,
        json: serde_json::Value,
        extra_headers: &[(String, String)],
    ) -> Result<reqwest::Response> {
        let url = self.resolve(target)?;
        let mut rb = self.apply_auth(&url, self.client.post(url.clone()))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(&json);
        for (k, v) in extra_headers {
            rb = rb.header(k, v);
        }
        self.follow_post_redirects(rb, &url).await
    }

    async fn follow_post_redirects(
        &self,
        mut rb: reqwest::RequestBuilder,
        first_url: &Url,
    ) -> Result<reqwest::Response> {
        // Manual follow: after a POST redirect we re-issue a GET to the
        // Location with auth re-applied.
        let mut current_url = first_url.clone();
        for _ in 0..8 {
            let resp = rb.send().await?;
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("redirect without Location header"))?;
                current_url = current_url.join(loc)?;
                rb = self.apply_auth(&current_url, self.client.get(current_url.clone()));
                continue;
            }
            return Ok(resp);
        }
        Err(anyhow!("too many redirects"))
    }

    pub fn resolve(&self, target: &str) -> Result<Url> {
        if target.starts_with("http://") || target.starts_with("https://") {
            Url::parse(target).context("invalid URL")
        } else {
            self.base_url
                .join(target.trim_start_matches('/'))
                .map_err(|e| anyhow!("bad path: {e}"))
        }
    }
}

pub fn summarize(body: &str, max: usize) -> String {
    let s: String = body.chars().filter(|c| !c.is_control()).take(max).collect();
    if s.is_empty() { "<empty>".into() } else { s }
}

pub fn shared_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(20))
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ctf-mcp/0.1")
        .build()
        .expect("failed to build http client")
}
