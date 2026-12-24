//! Fast concurrent deep HTTP discovery, passive checks, and HAR/Burp XML parsing in Rust.

use crate::security::{is_url_in_scope, redact_text, RateLimiter, REDACTED_MARKER};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use url::Url;

#[derive(Debug, Deserialize)]
pub struct DiscoverRequest {
    pub target_url: String,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    #[serde(default)]
    pub max_depth: usize,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default)]
    pub rate_limit_rps: Option<u32>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub seed_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub redact: bool,
}

fn default_true() -> bool {
    true
}

fn maybe_redact(input: &str, secrets: &[String], redact: bool) -> String {
    if redact {
        redact_text(input, secrets)
    } else {
        input.to_string()
    }
}

fn default_max_pages() -> usize {
    500
}

fn default_concurrency() -> usize {
    8
}

#[derive(Debug, Serialize)]
pub struct DiscoverResponse {
    pub endpoints: Vec<Value>,
    pub findings: Vec<Value>,
    pub errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ParseTrafficRequest {
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    pub har_content: Option<String>,
    pub xml_content: Option<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default = "default_true")]
    pub redact: bool,
}

#[derive(Debug, Serialize)]
pub struct ParseTrafficResponse {
    pub endpoints: Vec<Value>,
    pub findings: Vec<Value>,
    pub errors: Vec<String>,
}

const SKIP_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".tiff", ".avif", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".wav", ".ogg", ".webm", ".avi", ".mov",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".exe", ".dll", ".dmg", ".iso", ".css",
    ".scss", ".less", ".map",
];

const JS_EXTENSIONS: &[&str] = &[".js", ".mjs", ".cjs"];

const MIME_PREFIX_EXCLUSIONS: &[&str] = &[
    "/application/",
    "/text/",
    "/image/",
    "/font/",
    "/audio/",
    "/video/",
    "/multipart/",
    "/x-",
];

fn attr_link_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:href|action|src|data-url|data-href|data-src|data-endpoint|formaction|poster)\s*=\s*(?:["']([^"']+)["']|([^\s"'=<>`]+))"#).unwrap()
    })
}

fn meta_refresh_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*?url\s*=\s*([^"'\s;>]+)["']"#).unwrap()
    })
}

fn js_call_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:fetch|axios\.(?:get|post|put|delete|patch|request)|\.open|\$\.(?:get|post|ajax)|router\.(?:push|replace)|navigate)\(\s*["']([^"'\s<>]+)["']"#).unwrap()
    })
}

fn js_redirect_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:window\.)?location(?:\.href|\.assign|\.replace)?\s*=?\s*\(?\s*["']([^"'\s<>]+)["']"#).unwrap()
    })
}

fn quoted_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"["'](/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.{}:-]+)*(?:\?[^"'\s<>]+)?)["']"#).unwrap()
    })
}

fn abs_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s"'`<>()\\{}\[\]]+"#).unwrap())
}

fn sitemap_loc_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)<loc>\s*([^<\s]+)\s*</loc>"#).unwrap())
}

fn form_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).unwrap())
}

fn form_action_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).unwrap())
}

fn form_method_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bmethod\s*=\s*["']([^"']*)["']"#).unwrap())
}

fn input_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']"#).unwrap())
}

fn sql_error_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(you have an error in your sql syntax|sqlite3\.operationalerror|pg::syntaxerror|ora-\d{5}|unclosed quotation mark after the character string|sqlstate\[\w+\])").unwrap()
    })
}

fn stack_trace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(traceback \(most recent call last\):|fatal error:.* on line \d+|exception in thread ["']\w+["'])"#).unwrap()
    })
}

fn secret_leak_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16})").unwrap()
    })
}

fn is_skippable_static(url: &str) -> bool {
    if let Ok(parsed) = Url::parse(url) {
        let path = parsed.path().to_lowercase();
        return SKIP_EXTENSIONS.iter().any(|ext| path.ends_with(ext));
    }
    false
}

fn is_javascript_url(url: &str) -> bool {
    if let Ok(parsed) = Url::parse(url) {
        let path = parsed.path().to_lowercase();
        return JS_EXTENSIONS.iter().any(|ext| path.ends_with(ext));
    }
    false
}

fn canonicalize_url(raw: &str, base: Option<&Url>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
        || lower.starts_with("about:")
        || lower.starts_with('#')
    {
        return None;
    }

    let mut parsed = match base {
        Some(b) => b.join(trimmed).ok()?,
        None => Url::parse(trimmed).ok()?,
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    parsed.set_fragment(None);

    let segments: Vec<&str> = parsed.path().split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() > 25 {
        return None;
    }
    if segments.len() >= 5 {
        let mut streak = 1usize;
        for i in 1..segments.len() {
            if segments[i] == segments[i - 1] {
                streak += 1;
                if streak > 3 {
                    return None;
                }
            } else {
                streak = 1;
            }
        }
    }

    let mut out = parsed.to_string();
    if parsed.path() == "/" && parsed.query().is_none() && out.ends_with('/') {
        out.pop();
    }
    if out.len() > 2048 {
        return None;
    }
    Some(out)
}

fn is_valid_js_path_hint(path: &str) -> bool {
    let lower = path.to_lowercase();
    if lower.starts_with("//") || MIME_PREFIX_EXCLUSIONS.iter().any(|p| lower.starts_with(p)) {
        return false;
    }
    if path.contains('*') || path.contains('\\') || path.contains("${") || path.contains('`') {
        return false;
    }
    path.len() >= 2 && path.len() <= 300
}

fn parse_robots_lines(base: &Url, body: &str, scopes: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in body.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((dir, val)) = line.split_once(':') else {
            continue;
        };
        let d = dir.trim().to_lowercase();
        let v = val.trim();
        if v.is_empty() {
            continue;
        }
        if d == "allow" || d == "disallow" {
            let cleaned = v.split('*').next().unwrap_or("").trim_end_matches('$');
            if cleaned.is_empty() || cleaned == "/" {
                continue;
            }
            if let Some(c) = canonicalize_url(cleaned, Some(base)) {
                if is_url_in_scope(&c, scopes) && !is_skippable_static(&c) {
                    out.push(c);
                }
            }
        } else if d == "sitemap" {
            if let Some(c) = canonicalize_url(v, Some(base)) {
                if is_url_in_scope(&c, scopes) {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn extract_targets_from_body(
    base_url: &str,
    body: &str,
    content_type: &str,
    scopes: &[String],
) -> (Vec<String>, Vec<String>, Vec<Value>) {
    let mut raw_refs: Vec<String> = Vec::new();
    let mut form_endpoints: Vec<Value> = Vec::new();
    let Ok(base) = Url::parse(base_url) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };

    let ct_lower = content_type.to_lowercase();
    let sample_prefix: String = body.chars().take(1500).collect();
    let sample_lower = sample_prefix.to_lowercase();
    let is_html = ct_lower.contains("html")
        || sample_lower.contains("<html")
        || sample_lower.contains("<a ")
        || sample_lower.contains("<form");
    let is_js = ct_lower.contains("javascript") || is_javascript_url(base_url);
    let is_xml = ct_lower.contains("xml") || sample_lower.contains("<urlset") || sample_lower.contains("<sitemapindex");

    if is_html {
        for cap in attr_link_regex().captures_iter(body) {
            if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
                raw_refs.push(m.as_str().to_string());
            }
        }
        for cap in meta_refresh_regex().captures_iter(body) {
            raw_refs.push(cap[1].to_string());
        }
        for cap in form_block_regex().captures_iter(body) {
            let attrs = &cap[1];
            let inner = &cap[2];
            let action = form_action_regex()
                .captures(attrs)
                .map(|c| c[1].to_string())
                .unwrap_or_else(|| base_url.to_string());
            let method = form_method_regex()
                .captures(attrs)
                .map(|c| c[1].trim().to_uppercase())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "GET".to_string());
            let has_password = inner.to_lowercase().contains("password");

            let mut params: Vec<String> = Vec::new();
            for icap in input_name_regex().captures_iter(inner) {
                let name = icap[1].trim();
                if !name.is_empty() {
                    params.push(format!("{name}=test"));
                }
            }
            let encoded = params.join("&");

            if let Some(action_url) = canonicalize_url(&action, Some(&base)) {
                if is_url_in_scope(&action_url, scopes) {
                    if method == "GET" {
                        if !encoded.is_empty() {
                            if let Ok(mut parsed_action) = Url::parse(&action_url) {
                                parsed_action.set_query(Some(&encoded));
                                raw_refs.push(parsed_action.to_string());
                            } else {
                                raw_refs.push(action_url);
                            }
                        } else {
                            raw_refs.push(action_url);
                        }
                    } else {
                        let tags = if has_password {
                            vec!["form_discovery", "auth_wall"]
                        } else {
                            vec!["form_discovery"]
                        };
                        form_endpoints.push(json!({
                            "source_tool": "rust-discover",
                            "method": method,
                            "url": action_url,
                            "status_code": 200,
                            "latency_ms": 0,
                            "request_headers": { "Content-Type": "application/x-www-form-urlencoded" },
                            "request_body": encoded,
                            "response_headers": {},
                            "response_snippet": if has_password { "<input type=\"password\">" } else { "" },
                            "tags": tags,
                        }));
                    }
                }
            }
        }
    }

    if is_html || is_js {
        for cap in js_call_regex().captures_iter(body) {
            raw_refs.push(cap[1].to_string());
        }
        for cap in js_redirect_regex().captures_iter(body) {
            raw_refs.push(cap[1].to_string());
        }
        for cap in quoted_path_regex().captures_iter(body) {
            let p = &cap[1];
            if is_valid_js_path_hint(p) {
                raw_refs.push(p.to_string());
            }
        }
    }

    if is_xml {
        for cap in sitemap_loc_regex().captures_iter(body) {
            raw_refs.push(cap[1].to_string());
        }
    }

    for m in abs_url_regex().find_iter(body) {
        let cleaned = m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':' | ')' | '\'' | '"'));
        raw_refs.push(cleaned.to_string());
    }

    let mut urls = Vec::new();
    let mut scripts = Vec::new();
    let mut seen_u = HashSet::new();
    let mut seen_s = HashSet::new();

    for r in raw_refs {
        let Some(canon) = canonicalize_url(&r, Some(&base)) else {
            continue;
        };
        if !is_url_in_scope(&canon, scopes) {
            continue;
        }
        if is_javascript_url(&canon) {
            if seen_s.insert(canon.clone()) {
                scripts.push(canon);
            }
            continue;
        }
        if is_skippable_static(&canon) {
            continue;
        }
        if seen_u.insert(canon.clone()) {
            urls.push(canon);
        }
    }

    (urls, scripts, form_endpoints)
}

pub async fn run_discover(req: DiscoverRequest) -> DiscoverResponse {
    let mut endpoints = Vec::new();
    let mut findings = Vec::new();
    let mut errors = Vec::new();

    let scopes = if req.allowed_scopes.is_empty() {
        vec![req.target_url.clone()]
    } else {
        req.allowed_scopes.clone()
    };

    let mut default_headers = HeaderMap::new();
    for (k, v) in &req.headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            default_headers.insert(hn, hv);
        }
    }

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
        .default_headers(default_headers)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return DiscoverResponse {
                endpoints,
                findings,
                errors: vec![format!("Failed to build HTTP client: {e}")],
            }
        }
    };

    let max_pages = req.max_pages.clamp(1, 5000);
    let max_depth = req.max_depth; // 0 = unlimited
    let concurrency = req.concurrency.clamp(1, 20);
    let redact_enabled = req.redact;
    let limiter = RateLimiter::new(req.rate_limit_rps);
    let secrets: Vec<String> = req.headers.values().cloned().collect();

    let mut queue: VecDeque<(String, usize, bool)> = VecDeque::new();
    let mut queued: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut script_queue: VecDeque<String> = VecDeque::new();
    let mut queued_scripts: HashSet<String> = HashSet::new();
    let mut visited_scripts: HashSet<String> = HashSet::new();
    let mut seen_forms: HashSet<(String, String)> = HashSet::new();
    let mut header_check_count = 0usize;

    let enqueue_url = |raw: &str,
                       depth: usize,
                       speculative: bool,
                       queue: &mut VecDeque<(String, usize, bool)>,
                       queued: &mut HashSet<String>,
                       visited: &HashSet<String>,
                       script_queue: &mut VecDeque<String>,
                       queued_scripts: &mut HashSet<String>,
                       visited_scripts: &HashSet<String>| {
        if max_depth > 0 && depth > max_depth {
            return;
        }
        let Some(canon) = canonicalize_url(raw, None) else {
            return;
        };
        if !is_url_in_scope(&canon, &scopes) {
            return;
        }
        if is_javascript_url(&canon) {
            if !visited_scripts.contains(&canon) && queued_scripts.insert(canon.clone()) {
                script_queue.push_back(canon);
            }
            return;
        }
        if is_skippable_static(&canon) {
            return;
        }
        if !visited.contains(&canon) && queued.insert(canon.clone()) {
            queue.push_back((canon, depth, speculative));
        }
    };

    if req.seed_urls.is_empty() {
        enqueue_url(
            &req.target_url,
            0,
            false,
            &mut queue,
            &mut queued,
            &visited,
            &mut script_queue,
            &mut queued_scripts,
            &visited_scripts,
        );
    } else {
        for s in &req.seed_urls {
            enqueue_url(
                s,
                0,
                false,
                &mut queue,
                &mut queued,
                &visited,
                &mut script_queue,
                &mut queued_scripts,
                &visited_scripts,
            );
        }
    }

    if let Ok(parsed_target) = Url::parse(&req.target_url) {
        if let Some(host) = parsed_target.host_str() {
            let origin = match parsed_target.port() {
                Some(p) => format!("{}://{}:{}", parsed_target.scheme(), host, p),
                None => format!("{}://{}", parsed_target.scheme(), host),
            };
            enqueue_url(
                &format!("{origin}/robots.txt"),
                0,
                true,
                &mut queue,
                &mut queued,
                &visited,
                &mut script_queue,
                &mut queued_scripts,
                &visited_scripts,
            );
            enqueue_url(
                &format!("{origin}/sitemap.xml"),
                0,
                true,
                &mut queue,
                &mut queued,
                &visited,
                &mut script_queue,
                &mut queued_scripts,
                &visited_scripts,
            );
        }
    }

    let primary_canon = canonicalize_url(&req.target_url, None).unwrap_or_else(|| req.target_url.clone());
    let max_scripts = 120usize;

    while (!queue.is_empty() && visited.len() < max_pages)
        || (!script_queue.is_empty() && visited_scripts.len() < max_scripts && visited.len() < max_pages)
    {
        let mut join_set = JoinSet::new();
        while !queue.is_empty() && visited.len() < max_pages && join_set.len() < concurrency {
            let Some((url, depth, speculative)) = queue.pop_front() else {
                break;
            };
            if !visited.insert(url.clone()) {
                continue;
            }
            let c = client.clone();
            let l = limiter.clone();
            join_set.spawn(async move {
                if let Some(l) = l {
                    l.acquire().await;
                }
                let start = Instant::now();
                let res = c.get(&url).send().await;
                let latency_ms = start.elapsed().as_millis() as u64;
                (url, depth, speculative, latency_ms, res)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            let Ok((url, depth, speculative, latency_ms, res)) = joined else {
                continue;
            };
            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if speculative && status >= 400 {
                        continue;
                    }
                    let mut resp_headers = HashMap::new();
                    let mut set_cookies = Vec::new();
                    for (hk, hv) in resp.headers() {
                        if let Ok(val_str) = hv.to_str() {
                            let lower_k = hk.as_str().to_lowercase();
                            if lower_k == "set-cookie" {
                                set_cookies.push(val_str.to_string());
                            }
                            resp_headers.insert(lower_k, maybe_redact(val_str, &secrets, redact_enabled));
                        }
                    }
                    let content_type = resp_headers.get("content-type").cloned().unwrap_or_default();
                    let body_text = resp.text().await.unwrap_or_default();
                    let snippet: String = body_text.chars().take(800).collect();

                    let is_primary = url == primary_canon;
                    run_passive_checks(
                        &url,
                        status,
                        &resp_headers,
                        &set_cookies,
                        &body_text,
                        is_primary,
                        &mut header_check_count,
                        &secrets,
                        redact_enabled,
                        &mut findings,
                    );

                    if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(loc) = resp_headers.get("location") {
                            if let Ok(base) = Url::parse(&url) {
                                if let Some(resolved) = canonicalize_url(loc, Some(&base)) {
                                    enqueue_url(
                                        &resolved,
                                        depth + 1,
                                        false,
                                        &mut queue,
                                        &mut queued,
                                        &visited,
                                        &mut script_queue,
                                        &mut queued_scripts,
                                        &visited_scripts,
                                    );
                                }
                            }
                        }
                    }

                    if url.to_lowercase().ends_with("/robots.txt") && status < 400 {
                        if let Ok(base) = Url::parse(&url) {
                            for r_url in parse_robots_lines(&base, &body_text, &scopes) {
                                enqueue_url(
                                    &r_url,
                                    depth + 1,
                                    false,
                                    &mut queue,
                                    &mut queued,
                                    &visited,
                                    &mut script_queue,
                                    &mut queued_scripts,
                                    &visited_scripts,
                                );
                            }
                        }
                    }

                    if !body_text.is_empty() {
                        let (next_urls, next_scripts, forms) =
                            extract_targets_from_body(&url, &body_text, &content_type, &scopes);
                        for nu in next_urls {
                            enqueue_url(
                                &nu,
                                depth + 1,
                                false,
                                &mut queue,
                                &mut queued,
                                &visited,
                                &mut script_queue,
                                &mut queued_scripts,
                                &visited_scripts,
                            );
                        }
                        for su in next_scripts {
                            if !visited_scripts.contains(&su) && queued_scripts.insert(su.clone()) {
                                script_queue.push_back(su);
                            }
                        }
                        for form_ep in forms {
                            let fm = form_ep.get("method").and_then(|v| v.as_str()).unwrap_or("POST").to_string();
                            let fu = form_ep.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if !fu.is_empty() && seen_forms.insert((fm, fu)) {
                                endpoints.push(form_ep);
                            }
                        }
                    }

                    endpoints.push(json!({
                        "source_tool": "rust-discover",
                        "method": "GET",
                        "url": url,
                        "status_code": status,
                        "latency_ms": latency_ms,
                        "request_headers": {},
                        "request_body": "",
                        "response_headers": resp_headers,
                        "response_snippet": maybe_redact(&snippet, &secrets, redact_enabled),
                        "tags": ["rust_discovery", format!("depth_{depth}")],
                    }));
                }
                Err(e) => {
                    if !speculative {
                        errors.push(format!("Discovery failed on {url}: {e}"));
                    }
                }
            }
        }

        let mut script_set = JoinSet::new();
        while !script_queue.is_empty() && visited_scripts.len() < max_scripts && script_set.len() < concurrency {
            let Some(su) = script_queue.pop_front() else {
                break;
            };
            if !visited_scripts.insert(su.clone()) {
                continue;
            }
            let c = client.clone();
            let l = limiter.clone();
            script_set.spawn(async move {
                if let Some(l) = l {
                    l.acquire().await;
                }
                let res = c.get(&su).send().await;
                (su, res)
            });
        }

        while let Some(joined) = script_set.join_next().await {
            let Ok((su, Ok(resp))) = joined else {
                continue;
            };
            if resp.status().as_u16() >= 400 {
                continue;
            }
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/javascript")
                .to_string();
            let text = resp.text().await.unwrap_or_default();
            let clipped: String = text.chars().take(400_000).collect();
            let (next_urls, next_scripts, _) = extract_targets_from_body(&su, &clipped, &ct, &scopes);
            for nu in next_urls {
                enqueue_url(
                    &nu,
                    1,
                    false,
                    &mut queue,
                    &mut queued,
                    &visited,
                    &mut script_queue,
                    &mut queued_scripts,
                    &visited_scripts,
                );
            }
            for nsu in next_scripts {
                if !visited_scripts.contains(&nsu) && queued_scripts.insert(nsu.clone()) {
                    script_queue.push_back(nsu);
                }
            }
        }
    }

    DiscoverResponse {
        endpoints,
        findings,
        errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_passive_checks(
    url: &str,
    _status: u16,
    headers: &HashMap<String, String>,
    set_cookies: &[String],
    body: &str,
    is_primary: bool,
    header_check_count: &mut usize,
    secrets: &[String],
    redact_enabled: bool,
    findings: &mut Vec<Value>,
) {
    let ct = headers.get("content-type").map(|s| s.to_lowercase()).unwrap_or_default();
    if (is_primary || ct.contains("text/html")) && *header_check_count < 15 {
        *header_check_count += 1;
        check_security_headers(url, headers, findings);
    }

    for cookie_hdr in set_cookies {
        let name = cookie_hdr.split('=').next().unwrap_or("cookie").trim();
        let lower_c = cookie_hdr.to_lowercase();
        if !lower_c.contains("httponly") {
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Session Management",
                "severity": "LOW",
                "title": format!("Cookie Without HttpOnly Flag ({name})"),
                "endpoint": url,
                "parameter": name,
                "description": format!("Set-Cookie for '{name}' on {url} is missing the HttpOnly attribute."),
                "remediation": "Set the HttpOnly flag on sensitive session cookies.",
                "evidence": { "cookie": name },
                "raw_tool_output": "Passive check: missing HttpOnly attribute",
            }));
        }
    }

    let acao = headers.get("access-control-allow-origin").map(|s| s.trim()).unwrap_or("");
    let acac = headers
        .get("access-control-allow-credentials")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if acao == "*" && acac == "true" {
        findings.push(json!({
            "source_tool": "rust-discover",
            "category": "CORS Misconfiguration",
            "severity": "HIGH",
            "title": "Wildcard CORS With Credentials Enabled",
            "endpoint": url,
            "parameter": "Access-Control-Allow-Origin",
            "description": format!("{url} sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true."),
            "remediation": "Restrict Access-Control-Allow-Origin to trusted origins.",
            "evidence": { "acao": acao, "acac": acac },
            "raw_tool_output": format!("ACAO={acao}; ACAC={acac}"),
        }));
    }

    if !body.is_empty() {
        let sample: String = body.chars().take(100_000).collect();
        if let Some(m) = sql_error_regex().find(&sample) {
            let matched_short: String = m.as_str().chars().take(120).collect();
            let matched_raw: String = m.as_str().chars().take(300).collect();
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Information Disclosure",
                "severity": "HIGH",
                "title": "Database Error Message Disclosure",
                "endpoint": url,
                "parameter": Value::Null,
                "description": format!("Response from {url} exposes database error details."),
                "remediation": "Handle database exceptions gracefully and suppress raw SQL errors.",
                "evidence": { "matched": matched_short },
                "raw_tool_output": matched_raw,
            }));
        }
        if let Some(m) = stack_trace_regex().find(&sample) {
            let matched_short: String = m.as_str().chars().take(120).collect();
            let matched_raw: String = m.as_str().chars().take(300).collect();
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Information Disclosure",
                "severity": "MEDIUM",
                "title": "Application Stack Trace Disclosure",
                "endpoint": url,
                "parameter": Value::Null,
                "description": format!("Response from {url} exposes an internal stack trace."),
                "remediation": "Disable verbose error/debug output in production.",
                "evidence": { "matched": matched_short },
                "raw_tool_output": matched_raw,
            }));
        }
        if let Some(m) = secret_leak_regex().find(&sample) {
            let matched_short: String = m.as_str().chars().take(120).collect();
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Sensitive Data Exposure",
                "severity": "CRITICAL",
                "title": "Exposed Private Key or Cloud Credential",
                "endpoint": url,
                "parameter": Value::Null,
                "description": format!("Response from {url} appears to expose sensitive credential material."),
                "remediation": "Revoke exposed secrets and remove them from web responses.",
                "evidence": {},
                "raw_tool_output": maybe_redact(&matched_short, secrets, redact_enabled),
            }));
        }
        let sample_lower = sample.to_lowercase();
        if sample_lower.contains("<title>index of /") || sample_lower.contains("directory listing for /") {
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Security Misconfiguration",
                "severity": "MEDIUM",
                "title": "Directory Listing Enabled",
                "endpoint": url,
                "parameter": Value::Null,
                "description": format!("Directory indexing appears enabled at {url}."),
                "remediation": "Disable auto-index / directory listing on web servers.",
                "evidence": { "url": url },
                "raw_tool_output": "Passive check: directory index detected",
            }));
        }
    }
}

fn check_security_headers(url: &str, headers: &HashMap<String, String>, findings: &mut Vec<Value>) {
    let checks = [
        (
            "content-security-policy",
            "Missing Content-Security-Policy Header",
            "MEDIUM",
            "Define a strict Content-Security-Policy header to mitigate XSS and data injection.",
        ),
        (
            "x-frame-options",
            "Missing Anti-clickjacking Header (X-Frame-Options)",
            "LOW",
            "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors).",
        ),
        (
            "x-content-type-options",
            "X-Content-Type-Options Header Missing",
            "LOW",
            "Set X-Content-Type-Options: nosniff.",
        ),
    ];

    for (header_name, title, severity, remediation) in checks {
        if !headers.contains_key(header_name) {
            findings.push(json!({
                "source_tool": "rust-discover",
                "category": "Security Misconfiguration",
                "severity": severity,
                "title": title,
                "endpoint": url,
                "parameter": header_name,
                "description": format!("The HTTP response from {url} does not include the '{header_name}' security header."),
                "remediation": remediation,
                "evidence": { "missing_header": header_name },
                "raw_tool_output": format!("Passive check: missing {header_name}"),
            }));
        }
    }
}

pub fn parse_traffic(req: ParseTrafficRequest) -> ParseTrafficResponse {
    let mut endpoints = Vec::new();
    let mut findings = Vec::new();
    let mut errors = Vec::new();

    if let Some(har) = &req.har_content {
        match serde_json::from_str::<Value>(har) {
            Ok(data) => {
                if let Some(entries) = data.pointer("/log/entries").and_then(|v| v.as_array()) {
                    for entry in entries.iter().take(500) {
                        let url = entry.pointer("/request/url").and_then(|v| v.as_str()).unwrap_or("");
                        if url.is_empty() || !is_url_in_scope(url, &req.allowed_scopes) {
                            continue;
                        }
                        let method = entry
                            .pointer("/request/method")
                            .and_then(|v| v.as_str())
                            .unwrap_or("GET")
                            .to_uppercase();
                        let status = entry
                            .pointer("/response/status")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as u16;
                        let time_ms = entry.get("time").and_then(|v| v.as_u64()).unwrap_or(0);

                        let mut req_headers = serde_json::Map::new();
                        if let Some(arr) = entry.pointer("/request/headers").and_then(|v| v.as_array()) {
                            for h in arr {
                                if let (Some(n), Some(val)) = (
                                    h.get("name").and_then(|x| x.as_str()),
                                    h.get("value").and_then(|x| x.as_str()),
                                ) {
                                    let lower = n.to_lowercase();
                                    let masked = if req.redact && matches!(lower.as_str(), "authorization" | "cookie" | "x-api-key") {
                                        REDACTED_MARKER.to_string()
                                    } else {
                                        maybe_redact(val, &req.secrets, req.redact)
                                    };
                                    req_headers.insert(n.to_string(), Value::String(masked));
                                }
                            }
                        }

                        let req_body = entry
                            .pointer("/request/postData/text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let resp_text = entry
                            .pointer("/response/content/text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");

                        endpoints.push(json!({
                            "source_tool": "burp",
                            "method": method,
                            "url": url,
                            "status_code": status,
                            "latency_ms": time_ms,
                            "request_headers": req_headers,
                            "request_body": maybe_redact(&req_body.chars().take(800).collect::<String>(), &req.secrets, req.redact),
                            "response_headers": {},
                            "response_snippet": maybe_redact(&resp_text.chars().take(800).collect::<String>(), &req.secrets, req.redact),
                            "tags": ["burp_import", "rust_parsed"],
                        }));
                    }
                }
            }
            Err(e) => errors.push(format!("Invalid HAR JSON: {e}")),
        }
    }

    if let Some(xml) = &req.xml_content {
        parse_burp_xml(xml, &req.allowed_scopes, &req.secrets, req.redact, &mut endpoints, &mut findings, &mut errors);
    }

    ParseTrafficResponse {
        endpoints,
        findings,
        errors,
    }
}

fn parse_burp_xml(
    xml: &str,
    scopes: &[String],
    secrets: &[String],
    redact_enabled: bool,
    endpoints: &mut Vec<Value>,
    findings: &mut Vec<Value>,
    errors: &mut Vec<String>,
) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut current_tag = String::new();
    let mut in_item = false;
    let mut in_issue = false;
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut is_base64 = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if name == "item" {
                    in_item = true;
                    fields.clear();
                } else if name == "issue" {
                    in_issue = true;
                    fields.clear();
                } else {
                    is_base64 = e
                        .attributes()
                        .flatten()
                        .any(|a| a.key.as_ref() == b"base64" && a.value.as_ref() == b"true");
                    current_tag = name;
                }
            }
            Ok(Event::Text(e)) => {
                if (in_item || in_issue) && !current_tag.is_empty() {
                    if let Ok(txt) = e.unescape() {
                        let val = if is_base64 {
                            B64.decode(txt.as_bytes())
                                .map(|b| String::from_utf8_lossy(&b).to_string())
                                .unwrap_or_else(|_| txt.to_string())
                        } else {
                            txt.to_string()
                        };
                        fields.entry(current_tag.clone()).or_default().push_str(&val);
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if name == "item" && in_item {
                    in_item = false;
                    let url = fields.get("url").cloned().unwrap_or_default();
                    if is_url_in_scope(&url, scopes) {
                        let method = fields.get("method").cloned().unwrap_or_else(|| "GET".into()).to_uppercase();
                        let status = fields.get("status").and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
                        let req_raw = fields.get("request").cloned().unwrap_or_default();
                        let resp_raw = fields.get("response").cloned().unwrap_or_default();
                        endpoints.push(json!({
                            "source_tool": "burp",
                            "method": method,
                            "url": url,
                            "status_code": status,
                            "latency_ms": 0,
                            "request_headers": {},
                            "request_body": maybe_redact(&req_raw.chars().take(1000).collect::<String>(), secrets, redact_enabled),
                            "response_headers": {},
                            "response_snippet": maybe_redact(&resp_raw.chars().take(800).collect::<String>(), secrets, redact_enabled),
                            "tags": ["burp_import", "rust_parsed"],
                        }));
                    }
                } else if name == "issue" && in_issue {
                    in_issue = false;
                    let host = fields.get("host").cloned().unwrap_or_default();
                    let path = fields.get("path").cloned().unwrap_or_default();
                    let mut full_url = if host.is_empty() {
                        path
                    } else {
                        format!("{}/{}", host.trim_end_matches('/'), path.trim_start_matches('/'))
                    };
                    if !full_url.is_empty() && !full_url.starts_with("http") {
                        full_url = format!("https://{full_url}");
                    }
                    if !full_url.is_empty() && is_url_in_scope(&full_url, scopes) {
                        let sev_raw = fields.get("severity").map(|s| s.to_lowercase()).unwrap_or_default();
                        let sev = match sev_raw.as_str() {
                            "critical" => "CRITICAL",
                            "high" => "HIGH",
                            "medium" => "MEDIUM",
                            "low" => "LOW",
                            _ => "INFO",
                        };
                        let name_str = fields.get("name").cloned().unwrap_or_else(|| "Burp Issue".into());
                        let detail = fields.get("issueDetail").cloned().unwrap_or_default();
                        findings.push(json!({
                            "source_tool": "burp",
                            "category": name_str,
                            "severity": sev,
                            "title": name_str,
                            "endpoint": full_url,
                            "parameter": fields.get("location").filter(|s| !s.is_empty()),
                            "description": maybe_redact(&fields.get("issueBackground").cloned().unwrap_or_else(|| detail.clone()).chars().take(1500).collect::<String>(), secrets, redact_enabled),
                            "remediation": maybe_redact(&fields.get("remediationBackground").cloned().unwrap_or_default().chars().take(1000).collect::<String>(), secrets, redact_enabled),
                            "evidence": { "confidence": fields.get("confidence").cloned().unwrap_or_default() },
                            "raw_tool_output": maybe_redact(&detail.chars().take(2000).collect::<String>(), secrets, redact_enabled),
                        }));
                    }
                }
                current_tag.clear();
                is_base64 = false;
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                errors.push(format!("Invalid Burp XML: {e}"));
                break;
            }
            _ => {}
        }
        buf.clear();
    }
}

fn default_get_method() -> String {
    "GET".to_string()
}

fn default_inject_conc() -> usize {
    12
}

#[derive(Debug, Deserialize)]
pub struct InjectTarget {
    #[serde(default = "default_get_method")]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub request_body: String,
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct InjectFastRequest {
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub targets: Vec<InjectTarget>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub cookie: Option<String>,
    #[serde(default = "default_inject_conc")]
    pub concurrency: usize,
    #[serde(default)]
    pub rate_limit_rps: Option<u32>,
    #[serde(default = "default_true")]
    pub redact: bool,
}

#[derive(Debug, Serialize)]
pub struct InjectFastResponse {
    pub findings: Vec<Value>,
    pub tested_targets: usize,
    pub probes_sent: usize,
    pub access_logs: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Clone)]
struct ProbeVector {
    method: String,
    url: String,
    body: String,
    content_type: String,
    param_label: String,
}

fn build_vectors_for_payload(target: &InjectTarget, payload: &str) -> Vec<ProbeVector> {
    let mut vectors: Vec<ProbeVector> = Vec::new();
    let method = target.method.trim().to_uppercase();
    let base_ct = target
        .request_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if let Ok(parsed) = Url::parse(&target.url) {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for idx in 0..pairs.len().min(8) {
            let mut mutated_url = parsed.clone();
            {
                let mut qp = mutated_url.query_pairs_mut();
                qp.clear();
                for (j, (k, v)) in pairs.iter().enumerate() {
                    if j == idx {
                        qp.append_pair(k, &format!("{v}{payload}"));
                    } else {
                        qp.append_pair(k, v);
                    }
                }
            }
            vectors.push(ProbeVector {
                method: method.clone(),
                url: mutated_url.to_string(),
                body: target.request_body.clone(),
                content_type: base_ct.clone(),
                param_label: format!("query:{}", pairs[idx].0),
            });
        }

        let trimmed_body = target.request_body.trim();
        if !trimmed_body.is_empty() && (trimmed_body.starts_with('{') || base_ct.to_lowercase().contains("json")) {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed_body) {
                let keys: Vec<String> = obj.keys().take(8).cloned().collect();
                for k in keys {
                    if matches!(obj.get(&k), Some(Value::String(_) | Value::Number(_) | Value::Bool(_))) {
                        let mut cloned = obj.clone();
                        let base_val = match obj.get(&k) {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Number(n)) => n.to_string(),
                            Some(Value::Bool(b)) => b.to_string(),
                            _ => String::new(),
                        };
                        cloned.insert(k.clone(), Value::String(format!("{base_val}{payload}")));
                        vectors.push(ProbeVector {
                            method: method.clone(),
                            url: target.url.clone(),
                            body: Value::Object(cloned).to_string(),
                            content_type: "application/json".to_string(),
                            param_label: format!("json:{k}"),
                        });
                    }
                }
            }
        } else if !trimmed_body.is_empty() && trimmed_body.contains('=') {
            let form_pairs: Vec<(String, String)> = trimmed_body
                .split('&')
                .filter_map(|part| {
                    let mut sp = part.splitn(2, '=');
                    let k = sp.next()?.trim().to_string();
                    if k.is_empty() {
                        return None;
                    }
                    let v = sp.next().unwrap_or("").to_string();
                    Some((k, v))
                })
                .collect();
            for idx in 0..form_pairs.len().min(8) {
                let mut rebuilt: Vec<String> = Vec::with_capacity(form_pairs.len());
                for (j, (k, v)) in form_pairs.iter().enumerate() {
                    if j == idx {
                        rebuilt.push(format!("{k}={v}{payload}"));
                    } else {
                        rebuilt.push(format!("{k}={v}"));
                    }
                }
                vectors.push(ProbeVector {
                    method: method.clone(),
                    url: target.url.clone(),
                    body: rebuilt.join("&"),
                    content_type: "application/x-www-form-urlencoded".to_string(),
                    param_label: format!("form:{}", form_pairs[idx].0),
                });
            }
        }

        // Fallback: numeric or ID path segment on GET/PUT/POST/PATCH/DELETE when no query/body vector found
        if vectors.is_empty() {
            let segs: Vec<String> = parsed
                .path_segments()
                .map(|it| it.filter(|s| !s.is_empty()).map(|s| s.to_string()).collect())
                .unwrap_or_default();
            if let Some((last_idx, last_seg)) = segs.iter().enumerate().rev().find(|(_, s)| {
                s.chars().all(|c| c.is_ascii_digit())
                    || (segs.len() >= 2 && s.len() <= 36 && !s.contains('.'))
            }) {
                let mut mutated_segs = segs.clone();
                mutated_segs[last_idx] = format!("{last_seg}{payload}");
                let mut mutated_url = parsed.clone();
                mutated_url.set_path(&format!("/{}", mutated_segs.join("/")));
                vectors.push(ProbeVector {
                    method,
                    url: mutated_url.to_string(),
                    body: target.request_body.clone(),
                    content_type: base_ct,
                    param_label: format!("path_segment:{last_seg}"),
                });
            }
        }
    }

    vectors
}

async fn send_inject_request(
    client: &reqwest::Client,
    method: &str,
    url: &str,
    body: &str,
    content_type: &str,
    shared_headers: &HeaderMap,
    extra_headers: &HashMap<String, String>,
    limiter: Option<&RateLimiter>,
) -> Result<(u16, String, u128), String> {
    let req_method = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut builder = client.request(req_method.clone(), url);

    for (k, v) in shared_headers {
        builder = builder.header(k, v);
    }
    for (k, v) in extra_headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            builder = builder.header(hn, hv);
        }
    }
    if !body.is_empty() && req_method != reqwest::Method::GET && req_method != reqwest::Method::HEAD {
        if !content_type.is_empty() {
            builder = builder.header("content-type", content_type);
        }
        builder = builder.body(body.to_string());
    }

    if let Some(l) = limiter {
        l.acquire().await;
    }
    let t0 = Instant::now();
    let resp = builder.send().await.map_err(|e| e.to_string())?;
    let latency = t0.elapsed().as_millis();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text, latency))
}

pub async fn run_inject_fast(req: InjectFastRequest) -> InjectFastResponse {
    use zeroize::Zeroize;

    let mut findings: Vec<Value> = Vec::new();
    let mut access_logs: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut tested_targets = 0usize;
    let mut probes_sent = 0usize;

    let mut secrets: Vec<String> = req.headers.values().cloned().collect();
    if let Some(c) = &req.cookie {
        secrets.push(c.clone());
    }

    let mut shared_headers = HeaderMap::new();
    for (k, v) in &req.headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            shared_headers.insert(hn, hv);
        }
    }
    if let Some(cookie) = &req.cookie {
        if let Ok(hv) = HeaderValue::from_str(cookie) {
            shared_headers.insert(HeaderName::from_static("cookie"), hv);
        }
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
    else {
        return InjectFastResponse {
            findings,
            tested_targets: 0,
            probes_sent: 0,
            access_logs,
            errors: vec!["Failed to initialize Rust HTTP client for fast injection.".to_string()],
        };
    };

    let shared_client = std::sync::Arc::new(client);
    let shared_hdrs = std::sync::Arc::new(shared_headers);
    let shared_secrets = std::sync::Arc::new(secrets);

    let max_conc = req.concurrency.clamp(1, 20);
    let limiter = RateLimiter::new(req.rate_limit_rps);
    let scopes = req.allowed_scopes.clone();
    let redact = req.redact;

    let mut valid_targets: Vec<InjectTarget> = Vec::new();
    for t in req.targets {
        if is_url_in_scope(&t.url, &scopes) {
            valid_targets.push(t);
        }
        if valid_targets.len() >= 100 {
            break;
        }
    }

    let mut join_set: JoinSet<(usize, Vec<Value>, Vec<String>, Vec<String>)> = JoinSet::new();
    let mut next_idx = 0usize;

    let spawn_next = |join_set: &mut JoinSet<_>, target: InjectTarget| {
        let client = shared_client.clone();
        let hdrs = shared_hdrs.clone();
        let secs = shared_secrets.clone();
        let limiter = limiter.clone();
        join_set.spawn(async move {
            let mut t_findings: Vec<Value> = Vec::new();
            let mut t_logs: Vec<String> = Vec::new();
            let mut t_errs: Vec<String> = Vec::new();
            let mut local_probes = 0usize;

            let method = target.method.trim().to_uppercase();
            let base_ct = target
                .request_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();

            let baseline = send_inject_request(
                &client,
                &method,
                &target.url,
                &target.request_body,
                &base_ct,
                &hdrs,
                &target.request_headers,
                limiter.as_deref(),
            )
            .await;

            let (base_status, base_len) = match baseline {
                Ok((st, body, _)) => (st, body.len()),
                Err(e) => {
                    t_errs.push(format!("Baseline probe failed on {} {}: {e}", method, target.url));
                    return (0, t_findings, t_logs, t_errs);
                }
            };

            let vectors_quote = build_vectors_for_payload(&target, "'");
            let vectors_dquote = build_vectors_for_payload(&target, "\"");
            let vectors_true = build_vectors_for_payload(&target, "' OR '1'='1");
            let vectors_false = build_vectors_for_payload(&target, "' AND '1'='2");

            for idx in 0..vectors_quote.len() {
                let vq = &vectors_quote[idx];
                t_logs.push(format!("[INJECT] {} {} (vector={})", method, target.url, vq.param_label));

                let mut detected_msg: Option<(String, String, String)> = None;

                for (payload_label, vec_ref) in [("'", vq), ("\"", &vectors_dquote[idx])] {
                    local_probes += 1;
                    if let Ok((st, body, ms)) = send_inject_request(
                        &client,
                        &vec_ref.method,
                        &vec_ref.url,
                        &vec_ref.body,
                        &vec_ref.content_type,
                        &hdrs,
                        &target.request_headers,
                limiter.as_deref(),
                    )
                    .await
                    {
                        if let Some(m) = sql_error_regex().find(&body) {
                            detected_msg = Some((
                                "CRITICAL".to_string(),
                                format!("SQL Injection error signature ({}) on {}", m.as_str(), vq.param_label),
                                format!("Payload {payload_label} returned HTTP {st} ({ms}ms) matching SQL error '{}'", m.as_str()),
                            ));
                            break;
                        }
                        if stack_trace_regex().is_match(&body) || (base_status < 500 && st >= 500) {
                            detected_msg = Some((
                                "HIGH".to_string(),
                                format!("Server-side injection/error anomaly on {}", vq.param_label),
                                format!("Payload {payload_label} caused HTTP {st} (baseline HTTP {base_status}) in {ms}ms"),
                            ));
                            break;
                        }
                    }
                }

                if detected_msg.is_none() {
                    local_probes += 2;
                    let r_true = send_inject_request(
                        &client,
                        &vectors_true[idx].method,
                        &vectors_true[idx].url,
                        &vectors_true[idx].body,
                        &vectors_true[idx].content_type,
                        &hdrs,
                        &target.request_headers,
                limiter.as_deref(),
                    )
                    .await;
                    let r_false = send_inject_request(
                        &client,
                        &vectors_false[idx].method,
                        &vectors_false[idx].url,
                        &vectors_false[idx].body,
                        &vectors_false[idx].content_type,
                        &hdrs,
                        &target.request_headers,
                limiter.as_deref(),
                    )
                    .await;

                    if let (Ok((st_t, body_t, _)), Ok((st_f, body_f, _))) = (r_true, r_false) {
                        let len_diff = body_t.len().abs_diff(body_f.len());
                        let threshold = (base_len / 5).max(80);
                        if base_status < 500 && (st_t != st_f || len_diff > threshold) && !sql_error_regex().is_match(&body_f) {
                            detected_msg = Some((
                                "HIGH".to_string(),
                                format!("Boolean-based injection differential on {}", vq.param_label),
                                format!(
                                    "True payload (' OR '1'='1) returned HTTP {st_t} ({} bytes) vs False payload (' AND '1'='2) HTTP {st_f} ({} bytes)",
                                    body_t.len(),
                                    body_f.len()
                                ),
                            ));
                        }
                    }
                }

                if let Some((sev, title, evidence_text)) = detected_msg {
                    t_findings.push(json!({
                        "source_tool": "rust-inject",
                        "category": "SQL Injection",
                        "severity": sev,
                        "title": title,
                        "endpoint": format!("{} {}", method, target.url),
                        "parameter": vq.param_label,
                        "description": maybe_redact(&format!("Rust concurrent injector observed injectable behavior on {} {} ({}).", method, target.url, vq.param_label), &secs, redact),
                        "remediation": "Use parameterized queries / prepared statements for all query, JSON/form body, and path ID inputs.",
                        "evidence": { "engine": "rust-inject", "detail": maybe_redact(&evidence_text, &secs, redact) },
                        "raw_tool_output": maybe_redact(&evidence_text, &secs, redact),
                    }));
                }
            }

            (local_probes, t_findings, t_logs, t_errs)
        });
    };

    let mut pending = std::collections::VecDeque::from(valid_targets);
    tested_targets = pending.len();
    while next_idx < max_conc {
        if let Some(t) = pending.pop_front() {
            spawn_next(&mut join_set, t);
            next_idx += 1;
        } else {
            break;
        }
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok((p_cnt, mut tf, mut tl, mut te)) = res {
            probes_sent += p_cnt;
            findings.append(&mut tf);
            access_logs.append(&mut tl);
            errors.append(&mut te);
        }
        if let Some(t) = pending.pop_front() {
            spawn_next(&mut join_set, t);
        }
    }

    // Drop/zeroize header copies after task completion
    drop(shared_hdrs);
    if let Ok(mut sec_vec) = std::sync::Arc::try_unwrap(shared_secrets) {
        for s in &mut sec_vec {
            s.zeroize();
        }
    }

    InjectFastResponse {
        findings,
        tested_targets,
        probes_sent,
        access_logs,
        errors,
    }
}
