//! Fast concurrent HTTP discovery, passive header checks, and HAR/Burp XML parsing in Rust.

use crate::security::{is_url_in_scope, redact_text, REDACTED_MARKER};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use url::Url;

#[derive(Debug, Deserialize)]
pub struct DiscoverRequest {
    pub target_url: String,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

fn default_max_pages() -> usize {
    25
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
}

#[derive(Debug, Serialize)]
pub struct ParseTrafficResponse {
    pub endpoints: Vec<Value>,
    pub findings: Vec<Value>,
    pub errors: Vec<String>,
}

fn link_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)(?:href|action|src)=["']([^"'#]+)["']"#).unwrap())
}

fn api_hint_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"["'](/api/[^"'\s<>]+(?:\?[^"'\s<>]+)?)["']"#).unwrap())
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

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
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

    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let max_pages = req.max_pages.clamp(1, 60);
    queue.push_back(req.target_url.clone());

    let secrets: Vec<String> = req.headers.values().cloned().collect();

    while let Some(url) = queue.pop_front() {
        if visited.len() >= max_pages {
            break;
        }
        if visited.contains(&url) || !is_url_in_scope(&url, &scopes) {
            continue;
        }
        visited.insert(url.clone());

        let mut builder = client.get(&url);
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }

        let start = Instant::now();
        match builder.send().await {
            Ok(resp) => {
                let latency_ms = start.elapsed().as_millis() as u64;
                let status = resp.status().as_u16();
                let mut resp_headers = HashMap::new();
                for (hk, hv) in resp.headers() {
                    if let Ok(val_str) = hv.to_str() {
                        resp_headers.insert(hk.as_str().to_lowercase(), redact_text(val_str, &secrets));
                    }
                }
                let body_text = resp.text().await.unwrap_or_default();
                let snippet: String = body_text.chars().take(1200).collect();

                if url == req.target_url {
                    check_security_headers(&url, &resp_headers, &mut findings);
                }

                if let Ok(base) = Url::parse(&url) {
                    for cap in link_regex().captures_iter(&body_text) {
                        if let Ok(joined) = base.join(&cap[1]) {
                            let next_url = joined.to_string();
                            if is_url_in_scope(&next_url, &scopes) && !visited.contains(&next_url) {
                                queue.push_back(next_url);
                            }
                        }
                    }
                    for cap in api_hint_regex().captures_iter(&body_text) {
                        if let Ok(joined) = base.join(&cap[1]) {
                            let next_url = joined.to_string();
                            if is_url_in_scope(&next_url, &scopes) && !visited.contains(&next_url) {
                                queue.push_back(next_url);
                            }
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
                    "response_snippet": redact_text(&snippet.chars().take(800).collect::<String>(), &secrets),
                    "tags": ["rust_discovery"],
                }));
            }
            Err(e) => {
                errors.push(format!("Discovery failed on {url}: {e}"));
            }
        }
    }

    DiscoverResponse {
        endpoints,
        findings,
        errors,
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
                    for entry in entries.iter().take(300) {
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
                                    let masked = if matches!(lower.as_str(), "authorization" | "cookie" | "x-api-key") {
                                        REDACTED_MARKER.to_string()
                                    } else {
                                        redact_text(val, &req.secrets)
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
                            "request_body": redact_text(&req_body.chars().take(800).collect::<String>(), &req.secrets),
                            "response_headers": {},
                            "response_snippet": redact_text(&resp_text.chars().take(800).collect::<String>(), &req.secrets),
                            "tags": ["burp_import", "rust_parsed"],
                        }));
                    }
                }
            }
            Err(e) => errors.push(format!("Invalid HAR JSON: {e}")),
        }
    }

    if let Some(xml) = &req.xml_content {
        parse_burp_xml(xml, &req.allowed_scopes, &req.secrets, &mut endpoints, &mut findings, &mut errors);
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
                            "request_body": redact_text(&req_raw.chars().take(1000).collect::<String>(), secrets),
                            "response_headers": {},
                            "response_snippet": redact_text(&resp_raw.chars().take(800).collect::<String>(), secrets),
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
                            "description": redact_text(&fields.get("issueBackground").cloned().unwrap_or_else(|| detail.clone()).chars().take(1500).collect::<String>(), secrets),
                            "remediation": redact_text(&fields.get("remediationBackground").cloned().unwrap_or_default().chars().take(1000).collect::<String>(), secrets),
                            "evidence": { "confidence": fields.get("confidence").cloned().unwrap_or_default() },
                            "raw_tool_output": redact_text(&detail.chars().take(2000).collect::<String>(), secrets),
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
