//! aisec-proxy: Lightweight Rust HTTP/CONNECT intercepting proxy + control API for Site Map capture.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as AxumStatus},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::RwLock,
};
use url::Url;

const REDACTED: &str = "***REDACTED***";
const MAX_CAPTURE_ENTRIES: usize = 500;
const DEFAULT_RUNNER_TOKEN: &str = "aisec_internal_runner_token_change_me";

#[derive(Debug, Clone, Serialize)]
struct CapturedEvent {
    source_tool: String,
    method: String,
    url: String,
    status_code: u16,
    latency_ms: u64,
    request_headers: HashMap<String, String>,
    request_body: String,
    response_headers: HashMap<String, String>,
    response_snippet: String,
    tags: Vec<String>,
}

struct ProxyState {
    recording: bool,
    allowed_scopes: Vec<String>,
    events: VecDeque<CapturedEvent>,
    client: reqwest::Client,
    runner_token: String,
}

#[derive(Debug, Deserialize)]
struct ScopeUpdateReq {
    recording: bool,
    #[serde(default)]
    allowed_scopes: Vec<String>,
}

fn scope_matches(scope: &str, url: &Url, tunnel: bool) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let port = url.port_or_known_default();
    if scope.starts_with("http://") || scope.starts_with("https://") {
        let Ok(base) = Url::parse(scope) else {
            return false;
        };
        if base.host_str() != Some(host) || base.port_or_known_default() != port {
            return false;
        }
        // A CONNECT tunnel is opaque: only host and port can be checked.
        if tunnel {
            return true;
        }
        let prefix = base.path().trim_end_matches('/');
        return url.scheme() == base.scheme()
            && url
                .path()
                .to_lowercase()
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    }
    if let Some(domain) = scope.strip_prefix("*.") {
        return host == domain || host.ends_with(&format!(".{domain}"));
    }
    scope == host || port.is_some_and(|p| scope == format!("{host}:{p}"))
}

/// Nothing is in scope until a scan (or AISEC_PROXY_ALLOWED_SCOPES) names it.
fn is_in_scope(candidate: &str, scopes: &[String], tunnel: bool) -> bool {
    let Ok(url) = Url::parse(candidate) else {
        return false;
    };
    scopes.iter().any(|s| {
        let scope = s.trim().to_lowercase();
        !scope.is_empty() && scope_matches(&scope, &url, tunnel)
    })
}

fn check_runner_token(token: &str) -> Result<(), &'static str> {
    if token.trim().is_empty() {
        return Err("AISEC_RUNNER_TOKEN is empty. Set it to a random secret in .env (the installer does this).");
    }
    if token == DEFAULT_RUNNER_TOKEN || token.starts_with("CHANGE_ME") {
        return Err("AISEC_RUNNER_TOKEN is still the published placeholder. Set it to a random secret in .env.");
    }
    Ok(())
}

fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "authorization" | "cookie" | "set-cookie" | "x-api-key" | "proxy-authorization"
    )
}

fn verify_token(headers: &HeaderMap, expected: &str) -> Result<(), AxumStatus> {
    if expected.is_empty() {
        return Err(AxumStatus::UNAUTHORIZED);
    }
    let supplied = headers
        .get("x-runner-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if supplied.len() != expected.len() {
        return Err(AxumStatus::UNAUTHORIZED);
    }
    if supplied.as_bytes().ct_eq(expected.as_bytes()).into() {
        Ok(())
    } else {
        Err(AxumStatus::UNAUTHORIZED)
    }
}

async fn record_event(state: &Arc<RwLock<ProxyState>>, ev: CapturedEvent) {
    let mut guard = state.write().await;
    if !guard.recording || !is_in_scope(&ev.url, &guard.allowed_scopes, ev.method == "CONNECT") {
        return;
    }
    if guard.events.len() >= MAX_CAPTURE_ENTRIES {
        guard.events.pop_front();
    }
    guard.events.push_back(ev);
}

fn reply(status: StatusCode, message: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(message.as_bytes())));
    *response.status_mut() = status;
    response
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<RwLock<ProxyState>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let Some((authority, host, port)) = req.uri().authority().and_then(|a| {
            let port = a.port_u16()?;
            // Userinfo would make the checked host differ from the dialled one.
            (!a.as_str().contains('@')).then(|| (a.to_string(), a.host().to_string(), port))
        }) else {
            return Ok(reply(StatusCode::BAD_REQUEST, "CONNECT requires host:port"));
        };
        let allowed = {
            let guard = state.read().await;
            is_in_scope(&format!("https://{authority}"), &guard.allowed_scopes, true)
        };
        if !allowed {
            return Ok(reply(StatusCode::FORBIDDEN, "CONNECT target is outside the authorized scope"));
        }

        let tunnel_url = format!("https://{authority}");
        record_event(
            &state,
            CapturedEvent {
                source_tool: "rust-proxy".to_string(),
                method: "CONNECT".to_string(),
                url: tunnel_url,
                status_code: 200,
                latency_ms: 0,
                request_headers: HashMap::new(),
                request_body: String::new(),
                response_headers: HashMap::new(),
                response_snippet: "HTTPS CONNECT tunnel established".to_string(),
                tags: vec!["proxy_tunnel".to_string()],
            },
        )
        .await;

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let dial_host = host.trim_start_matches('[').trim_end_matches(']');
                    if let Ok(mut server) = TcpStream::connect((dial_host, port)).await {
                        let mut client_io = TokioIo::new(upgraded);
                        let _ = copy_bidirectional(&mut client_io, &mut server).await;
                    }
                }
                Err(_) => {}
            }
        });

        return Ok(Response::new(Full::new(Bytes::new())));
    }

    let method_str = req.method().as_str().to_uppercase();
    let target_url = if req.uri().scheme().is_some() {
        req.uri().to_string()
    } else if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok()) {
        let pq = req.uri().path_and_query().map(|x| x.as_str()).unwrap_or("/");
        format!("http://{host}{pq}")
    } else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"Cannot determine target URL")))
            .unwrap());
    };

    let allowed = {
        let guard = state.read().await;
        is_in_scope(&target_url, &guard.allowed_scopes, false)
    };
    if !allowed {
        return Ok(reply(StatusCode::FORBIDDEN, "Request target is outside the authorized scope"));
    }

    let mut req_headers_redacted = HashMap::new();
    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (hk, hv) in req.headers() {
        let name = hk.as_str().to_string();
        // Host is derived from the scope-checked URL, never taken from the client.
        if name.eq_ignore_ascii_case("proxy-connection") || name.eq_ignore_ascii_case("host") {
            continue;
        }
        if let Ok(val) = hv.to_str() {
            forward_headers.push((name.clone(), val.to_string()));
            req_headers_redacted.insert(
                name.clone(),
                if is_sensitive_header(&name) {
                    REDACTED.to_string()
                } else {
                    val.to_string()
                },
            );
        }
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => Bytes::new(),
    };
    let req_body_str = String::from_utf8_lossy(&body_bytes).chars().take(800).collect::<String>();

    let client = {
        let guard = state.read().await;
        guard.client.clone()
    };

    let Ok(req_method) = reqwest::Method::from_bytes(method_str.as_bytes()) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"Invalid HTTP method")))
            .unwrap());
    };

    let mut builder = client.request(req_method, &target_url);
    for (k, v) in forward_headers {
        builder = builder.header(&k, &v);
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes.to_vec());
    }

    let start = Instant::now();
    match builder.send().await {
        Ok(up_resp) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let status_u16 = up_resp.status().as_u16();
            let mut resp_headers_redacted = HashMap::new();
            let mut out_builder = Response::builder().status(StatusCode::from_u16(status_u16).unwrap_or(StatusCode::OK));

            for (hk, hv) in up_resp.headers() {
                let name = hk.as_str();
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    continue;
                }
                if let Ok(val) = hv.to_str() {
                    out_builder = out_builder.header(name, val);
                    resp_headers_redacted.insert(
                        name.to_lowercase(),
                        if is_sensitive_header(name) {
                            REDACTED.to_string()
                        } else {
                            val.to_string()
                        },
                    );
                }
            }

            let resp_bytes = up_resp.bytes().await.unwrap_or_default();
            let resp_snippet = String::from_utf8_lossy(&resp_bytes)
                .chars()
                .take(800)
                .collect::<String>();

            record_event(
                &state,
                CapturedEvent {
                    source_tool: "rust-proxy".to_string(),
                    method: method_str,
                    url: target_url,
                    status_code: status_u16,
                    latency_ms,
                    request_headers: req_headers_redacted,
                    request_body: req_body_str,
                    response_headers: resp_headers_redacted,
                    response_snippet: resp_snippet,
                    tags: vec!["proxy_capture".to_string()],
                },
            )
            .await;

            Ok(out_builder.body(Full::new(resp_bytes)).unwrap())
        }
        Err(err) => Ok(Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Full::new(Bytes::from(format!("Upstream proxy error: {err}"))))
            .unwrap()),
    }
}

async fn ctrl_health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "aisec-proxy", "engine": "rust" }))
}

async fn ctrl_scope(
    State(state): State<Arc<RwLock<ProxyState>>>,
    headers: HeaderMap,
    Json(req): Json<ScopeUpdateReq>,
) -> Result<Json<Value>, AxumStatus> {
    let expected = { state.read().await.runner_token.clone() };
    verify_token(&headers, &expected)?;
    let mut guard = state.write().await;
    guard.recording = req.recording;
    guard.allowed_scopes = req.allowed_scopes;
    Ok(Json(json!({ "recording": guard.recording, "allowed_scopes": guard.allowed_scopes })))
}

async fn ctrl_traffic(
    State(state): State<Arc<RwLock<ProxyState>>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AxumStatus> {
    let expected = { state.read().await.runner_token.clone() };
    verify_token(&headers, &expected)?;
    let guard = state.read().await;
    let items: Vec<CapturedEvent> = guard.events.iter().cloned().collect();
    Ok(Json(json!({ "endpoints": items })))
}

async fn ctrl_clear(
    State(state): State<Arc<RwLock<ProxyState>>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AxumStatus> {
    let expected = { state.read().await.runner_token.clone() };
    verify_token(&headers, &expected)?;
    let mut guard = state.write().await;
    guard.events.clear();
    Ok(Json(json!({ "cleared": true })))
}

async fn serve_proxy(listener: TcpListener, state: Arc<RwLock<ProxyState>>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let proxy_state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_proxy_request(req, proxy_state.clone()));
            let _ = http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(true)
                .serve_connection(io, svc)
                .with_upgrades()
                .await;
        });
    }
}

fn new_state(runner_token: String, allowed_scopes: Vec<String>) -> Arc<RwLock<ProxyState>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .build()
        .expect("Failed to initialize proxy HTTP client");

    Arc::new(RwLock::new(ProxyState {
        recording: true,
        allowed_scopes,
        events: VecDeque::with_capacity(MAX_CAPTURE_ENTRIES),
        client,
        runner_token,
    }))
}

#[tokio::main]
async fn main() {
    let runner_token = env::var("AISEC_RUNNER_TOKEN").unwrap_or_default();
    if let Err(reason) = check_runner_token(&runner_token) {
        eprintln!("aisec-proxy refusing to start: {reason}");
        std::process::exit(1);
    }
    let allowed_scopes = env::var("AISEC_PROXY_ALLOWED_SCOPES")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let state = new_state(runner_token, allowed_scopes);

    // Spawn Control API on 0.0.0.0:17489
    let ctrl_state = state.clone();
    tokio::spawn(async move {
        let app = Router::new()
            .route("/health", get(ctrl_health))
            .route("/control/scope", post(ctrl_scope))
            .route("/control/traffic", get(ctrl_traffic))
            .route("/control/clear", post(ctrl_clear))
            .with_state(ctrl_state);

        let listener = TcpListener::bind("0.0.0.0:17489")
            .await
            .expect("Failed to bind control API 0.0.0.0:17489");
        axum::serve(listener, app).await.expect("Control API failed");
    });

    // Proxy listener on 0.0.0.0:17488
    let addr: SocketAddr = ([0, 0, 0, 0], 17488).into();
    let listener = TcpListener::bind(addr).await.expect("Failed to bind proxy 0.0.0.0:17488");
    serve_proxy(listener, state).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn scopes(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_expected_token_rejects_every_caller() {
        let mut headers = HeaderMap::new();
        assert_eq!(verify_token(&headers, ""), Err(AxumStatus::UNAUTHORIZED));
        headers.insert("x-runner-token", "anything".parse().unwrap());
        assert_eq!(verify_token(&headers, ""), Err(AxumStatus::UNAUTHORIZED));
        assert_eq!(verify_token(&headers, "anything"), Ok(()));
    }

    #[test]
    fn refuses_to_start_with_empty_or_published_token() {
        assert!(check_runner_token("").is_err());
        assert!(check_runner_token(DEFAULT_RUNNER_TOKEN).is_err());
        assert!(check_runner_token("CHANGE_ME_LATER").is_err());
        assert!(check_runner_token("a-random-secret").is_ok());
    }

    #[test]
    fn scope_fails_closed_and_respects_boundaries() {
        assert!(!is_in_scope("http://example.com/", &[], false));
        assert!(!is_in_scope("https://example.com:443", &[], true));

        let url_scope = scopes(&["https://123.com/api"]);
        assert!(is_in_scope("https://123.com/api/users", &url_scope, false));
        assert!(!is_in_scope("https://123.com/apix", &url_scope, false));
        assert!(!is_in_scope("https://123.com.evil.com/api", &url_scope, false));
        assert!(is_in_scope("https://123.com:443", &url_scope, true));
        assert!(!is_in_scope("https://123.com:22", &url_scope, true));

        let hosts = scopes(&["localhost:17430", "secure.example:443", "*.wild.example"]);
        assert!(is_in_scope("http://localhost:17430/a", &hosts, false));
        assert!(!is_in_scope("http://localhost:5432/", &hosts, false));
        assert!(is_in_scope("https://secure.example:443", &hosts, true));
        assert!(is_in_scope("https://api.wild.example:443", &hosts, true));
        assert!(!is_in_scope("https://evilwild.example:443", &hosts, true));
    }

    async fn status_line(proxy: SocketAddr, request: String) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn connect_and_http_are_refused_outside_scope() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let state = new_state("a-random-secret".to_string(), Vec::new());
        tokio::spawn(serve_proxy(listener, state.clone()));

        let connect = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
        assert!(status_line(proxy, connect.clone()).await.contains("403"), "empty scope must refuse");

        state.write().await.allowed_scopes = scopes(&[&target_addr.to_string()]);
        assert!(status_line(proxy, connect).await.contains("200"));

        let other = "CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n".to_string();
        assert!(status_line(proxy, other).await.contains("403"));
        let http = "GET http://other.invalid/ HTTP/1.1\r\nHost: other.invalid\r\n\r\n".to_string();
        assert!(status_line(proxy, http).await.contains("403"));
    }
}
