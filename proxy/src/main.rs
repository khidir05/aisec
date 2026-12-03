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

fn is_in_scope(candidate: &str, scopes: &[String]) -> bool {
    if scopes.is_empty() {
        return true;
    }
    let Ok(parsed) = Url::parse(candidate) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_lowercase();
    let netloc = match parsed.port() {
        Some(p) => format!("{host_lower}:{p}"),
        None => host_lower.clone(),
    };
    let full = candidate.to_lowercase();
    for s in scopes {
        let sc = s.trim().to_lowercase();
        if sc.is_empty() {
            continue;
        }
        if sc.starts_with("http://") || sc.starts_with("https://") {
            if full.starts_with(sc.trim_end_matches('/')) {
                return true;
            }
        } else if netloc == sc || host_lower == sc {
            return true;
        }
    }
    false
}

fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "authorization" | "cookie" | "set-cookie" | "x-api-key" | "proxy-authorization"
    )
}

fn verify_token(headers: &HeaderMap, expected: &str) -> Result<(), AxumStatus> {
    if expected.is_empty() {
        return Ok(());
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
    if !guard.recording || !is_in_scope(&ev.url, &guard.allowed_scopes) {
        return;
    }
    if guard.events.len() >= MAX_CAPTURE_ENTRIES {
        guard.events.pop_front();
    }
    guard.events.push_back(ev);
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<RwLock<ProxyState>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let Some(authority) = req.uri().authority().map(|a| a.to_string()) else {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(b"Missing CONNECT authority")))
                .unwrap());
        };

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
                    if let Ok(mut server) = TcpStream::connect(&authority).await {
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

    let mut req_headers_redacted = HashMap::new();
    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (hk, hv) in req.headers() {
        let name = hk.as_str().to_string();
        if name.eq_ignore_ascii_case("proxy-connection") {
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

#[tokio::main]
async fn main() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .build()
        .expect("Failed to initialize proxy HTTP client");

    let state = Arc::new(RwLock::new(ProxyState {
        recording: true,
        allowed_scopes: Vec::new(),
        events: VecDeque::with_capacity(MAX_CAPTURE_ENTRIES),
        client,
        runner_token: env::var("AISEC_RUNNER_TOKEN").unwrap_or_default(),
    }));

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
