//! aisec-runners: Rust Axum service orchestrating k6, sqlmap, fast HTTP discovery, and HAR/XML parsing.

mod scanner;
mod security;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tempfile::TempDir;
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, sync::Notify, time::timeout};
use zeroize::Zeroize;

use crate::scanner::{
    parse_traffic, run_discover, run_inject_fast, DiscoverRequest, InjectFastRequest, ParseTrafficRequest,
};
use crate::security::redact_text;

#[derive(Clone)]
struct AppConfig {
    runner_token: String,
    max_k6_duration: u64,
    max_sqlmap_risk: u8,
    max_sqlmap_level: u8,
    abort_epoch: Arc<AtomicU64>,
    abort_notify: Arc<Notify>,
}

#[derive(Debug, Deserialize)]
struct K6RunRequest {
    script_js: String,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default = "default_true")]
    redact: bool,
    gomaxprocs: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SqlmapRunRequest {
    target_url: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    cookie: Option<String>,
    data: Option<String>,
    #[serde(default = "default_one")]
    risk: u8,
    #[serde(default = "default_one")]
    level: u8,
    #[serde(default)]
    delay_seconds: f64,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default = "default_true")]
    redact: bool,
}

#[derive(Debug, Serialize)]
struct ExecResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<Value>,
}

fn default_timeout() -> u64 {
    120
}
fn default_method() -> String {
    "GET".to_string()
}
fn default_one() -> u8 {
    1
}
fn default_true() -> bool {
    true
}

fn verify_token(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    if expected.is_empty() {
        return Ok(());
    }
    let supplied = headers
        .get("x-runner-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if supplied.as_bytes().len() != expected.as_bytes().len() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if supplied.as_bytes().ct_eq(expected.as_bytes()).into() {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "engine": "rust" }))
}

async fn run_k6(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
    Json(req): Json<K6RunRequest>,
) -> Result<Json<ExecResponse>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;

    let Ok(tmp_dir) = TempDir::new() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let summary_path = tmp_dir.path().join("summary.json");

    let max_wait = req.timeout_seconds.min(cfg.max_k6_duration + 60).clamp(5, 720);
    let mut cmd = Command::new("k6");
    // The script embeds auth headers, so it goes over stdin and never touches disk.
    cmd.kill_on_drop(true)
        .arg("run")
        .arg("--no-color")
        .arg("--summary-export")
        .arg(&summary_path)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(procs) = req.gomaxprocs {
        cmd.env("GOMAXPROCS", procs.clamp(1, 64).to_string());
    }
    let run = async {
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(req.script_js.as_bytes()).await?;
        }
        child.wait_with_output().await
    };

    let output = tokio::select! {
        res = timeout(Duration::from_secs(max_wait), run) => match res {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                return Ok(Json(ExecResponse {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("Failed to spawn k6: {e}"),
                    summary: Some(json!({})),
                }))
            }
            Err(_) => {
                return Ok(Json(ExecResponse {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: "k6 execution timed out".to_string(),
                    summary: Some(json!({})),
                }))
            }
        },
        _ = cfg.abort_notify.notified() => {
            return Ok(Json(ExecResponse {
                exit_code: -1,
                stdout: String::new(),
                stderr: "k6 execution aborted by scan cancellation".to_string(),
                summary: Some(json!({})),
            }))
        }
    };

    let summary_val = match tokio::fs::read_to_string(&summary_path).await {
        Ok(raw) => serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({})),
        Err(_) => json!({}),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    Ok(Json(ExecResponse {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: stdout.chars().rev().take(15000).collect::<String>().chars().rev().collect(),
        stderr: stderr.chars().rev().take(8000).collect::<String>().chars().rev().collect(),
        summary: Some(summary_val),
    }))
}

fn one_line(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

/// Write the target and its credentials to a 0600 sqlmap config file so none of it reaches argv.
fn write_sqlmap_config(dir: &Path, req: &SqlmapRunRequest) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    // Indented lines continue the previous value in sqlmap's INI parser.
    let mut config = format!(
        "[Target]\nurl = {}\n[Request]\nmethod = {}\n",
        one_line(&req.target_url),
        one_line(&req.method).to_uppercase()
    );
    if let Some(data) = &req.data {
        config.push_str(&format!("data = {}\n", data.lines().collect::<Vec<_>>().join("\n ")));
    }
    if let Some(cookie) = &req.cookie {
        config.push_str(&format!("cookie = {}\n", one_line(cookie)));
    }
    let headers: Vec<String> = req
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("cookie"))
        .map(|(k, v)| format!("{}: {}", one_line(k), one_line(v)))
        .collect();
    if !headers.is_empty() {
        config.push_str(&format!("headers = {}\n", headers.join("\n ")));
    }

    let path = dir.join("request.ini");
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    file.write_all(config.as_bytes())?;
    config.zeroize();
    Ok(path)
}

fn sqlmap_command(config: &Path, output_dir: &Path, risk: u8, level: u8, delay_seconds: f64) -> Command {
    let mut cmd = if Path::new("/opt/sqlmap/sqlmap.py").exists() {
        let mut c = Command::new("python3");
        c.arg("/opt/sqlmap/sqlmap.py");
        c
    } else {
        Command::new("sqlmap")
    };
    // --delay applies per thread, so a rate-limited run uses one thread.
    let paced = delay_seconds > 0.0;
    cmd.kill_on_drop(true)
        .arg("-c")
        .arg(config)
        .arg("--batch")
        .arg("--disable-coloring")
        .arg("--risk")
        .arg(risk.to_string())
        .arg("--level")
        .arg(level.to_string())
        .arg("--output-dir")
        .arg(output_dir)
        .arg("--timeout")
        .arg("15")
        .arg("--retries")
        .arg("1")
        .arg("--threads")
        .arg(if paced { "1" } else { "2" })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if paced {
        cmd.arg("--delay").arg(format!("{delay_seconds:.3}"));
    }
    cmd
}

async fn run_sqlmap(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
    Json(mut req): Json<SqlmapRunRequest>,
) -> Result<Json<ExecResponse>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;

    let Ok(tmp_dir) = TempDir::new() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let bounded_risk = req.risk.clamp(1, cfg.max_sqlmap_risk);
    let bounded_level = req.level.clamp(1, cfg.max_sqlmap_level);

    let mut secrets: Vec<String> = req.headers.values().cloned().collect();
    if let Some(c) = &req.cookie {
        secrets.push(c.clone());
    }

    let Ok(config_path) = write_sqlmap_config(tmp_dir.path(), &req) else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut cmd = sqlmap_command(&config_path, tmp_dir.path(), bounded_risk, bounded_level, req.delay_seconds);

    let max_wait = req.timeout_seconds.clamp(10, 300);
    let result = tokio::select! {
        r = timeout(Duration::from_secs(max_wait), cmd.output()) => Some(r),
        _ = cfg.abort_notify.notified() => None,
    };

    // Zeroize sensitive buffers immediately after process launch/completion
    if let Some(ref mut c) = req.cookie {
        c.zeroize();
    }
    for v in req.headers.values_mut() {
        v.zeroize();
    }

    let resp = match result {
        Some(Ok(Ok(out))) => {
            let stdout_raw = String::from_utf8_lossy(&out.stdout);
            let stderr_raw = String::from_utf8_lossy(&out.stderr);
            let safe_stdout = if req.redact {
                redact_text(&stdout_raw, &secrets)
            } else {
                stdout_raw.to_string()
            };
            let safe_stderr = if req.redact {
                redact_text(&stderr_raw, &secrets)
            } else {
                stderr_raw.to_string()
            };
            ExecResponse {
                exit_code: out.status.code().unwrap_or(-1),
                stdout: safe_stdout.chars().rev().take(20000).collect::<String>().chars().rev().collect(),
                stderr: safe_stderr.chars().rev().take(8000).collect::<String>().chars().rev().collect(),
                summary: None,
            }
        }
        Some(Ok(Err(e))) => ExecResponse {
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("Failed to spawn sqlmap: {e}"),
            summary: None,
        },
        Some(Err(_)) => ExecResponse {
            exit_code: -1,
            stdout: String::new(),
            stderr: "sqlmap execution timed out".to_string(),
            summary: None,
        },
        None => ExecResponse {
            exit_code: -1,
            stdout: String::new(),
            stderr: "sqlmap execution aborted by scan cancellation".to_string(),
            summary: None,
        },
    };

    for s in &mut secrets {
        s.zeroize();
    }
    Ok(Json(resp))
}

async fn discover_endpoint(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
    Json(req): Json<DiscoverRequest>,
) -> Result<Json<Value>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;
    let res = tokio::select! {
        r = run_discover(req) => r,
        _ = cfg.abort_notify.notified() => {
            return Ok(Json(json!({ "endpoints": [], "findings": [], "errors": ["Discovery aborted by cancellation"] })))
        }
    };
    Ok(Json(serde_json::to_value(res).unwrap_or_else(|_| json!({}))))
}

async fn parse_traffic_endpoint(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
    Json(req): Json<ParseTrafficRequest>,
) -> Result<Json<Value>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;
    let res = parse_traffic(req);
    Ok(Json(serde_json::to_value(res).unwrap_or_else(|_| json!({}))))
}

async fn inject_fast_endpoint(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
    Json(req): Json<InjectFastRequest>,
) -> Result<Json<Value>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;
    let res = tokio::select! {
        r = run_inject_fast(req) => r,
        _ = cfg.abort_notify.notified() => {
            return Ok(Json(json!({ "findings": [], "tested_targets": 0, "probes_sent": 0, "access_logs": [], "errors": ["Fast injection aborted by cancellation"] })))
        }
    };
    Ok(Json(serde_json::to_value(res).unwrap_or_else(|_| json!({}))))
}

async fn control_abort(
    State(cfg): State<Arc<AppConfig>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    verify_token(&headers, &cfg.runner_token)?;
    cfg.abort_epoch.fetch_add(1, Ordering::SeqCst);
    cfg.abort_notify.notify_waiters();
    Ok(Json(json!({ "status": "aborted" })))
}

#[tokio::main]
async fn main() {
    let cfg = Arc::new(AppConfig {
        runner_token: env::var("AISEC_RUNNER_TOKEN").unwrap_or_default(),
        max_k6_duration: env::var("AISEC_MAX_K6_DURATION_SECONDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600),
        max_sqlmap_risk: env::var("AISEC_MAX_SQLMAP_RISK")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1),
        max_sqlmap_level: env::var("AISEC_MAX_SQLMAP_LEVEL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1),
        abort_epoch: Arc::new(AtomicU64::new(0)),
        abort_notify: Arc::new(Notify::new()),
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/control/abort", post(control_abort))
        .route("/run/k6", post(run_k6))
        .route("/run/sqlmap", post(run_sqlmap))
        .route("/run/inject-fast", post(inject_fast_endpoint))
        .route("/run/discover", post(discover_endpoint))
        .route("/parse/traffic", post(parse_traffic_endpoint))
        .with_state(cfg);

    let listener = TcpListener::bind("0.0.0.0:17490").await.expect("Failed to bind 0.0.0.0:17490");
    axum::serve(listener, app).await.expect("aisec-runners server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sqlmap_secrets_stay_out_of_argv() {
        let dir = TempDir::new().unwrap();
        let req: SqlmapRunRequest = serde_json::from_value(json!({
            "target_url": "http://target.test/item?id=1",
            "method": "POST",
            "data": "user=a&password=body-secret",
            "cookie": "session=cookie-secret",
            "headers": { "Authorization": "Bearer header-secret\nurl = http://evil.test" },
        }))
        .unwrap();

        let config = write_sqlmap_config(dir.path(), &req).unwrap();
        let cmd = sqlmap_command(&config, dir.path(), 1, 1, 0.1);
        let argv: Vec<String> = cmd.as_std().get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        let joined = argv.join(" ");
        for secret in ["cookie-secret", "header-secret", "body-secret"] {
            assert!(!joined.contains(secret), "{secret} leaked into argv");
        }
        assert!(joined.contains("--delay 0.100"));

        let written = std::fs::read_to_string(&config).unwrap();
        assert!(written.contains("cookie = session=cookie-secret"));
        assert!(written.contains("headers = Authorization: Bearer header-secret url = http://evil.test"));
        assert_eq!(written.lines().filter(|l| l.starts_with("url =")).count(), 1);
        assert_eq!(std::fs::metadata(&config).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
