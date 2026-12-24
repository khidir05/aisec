# System Flow & Architecture

## 1. End-to-End Execution Flow (`ScanState` State Machine)

`aisec` orchestrates every assessment as an explicit, resumable state machine managed by `backend/app/core/state_machine.py` and executed asynchronously via `backend/app/orchestrator/pipeline.py`:

```mermaid
stateDiagram-v2
    [*] --> START_TESTING
    START_TESTING --> PROCESS_TESTING_PHASE_1: Scope & Pre-test Config Validated
    PROCESS_TESTING_PHASE_1 --> WAITING_CRUCIAL_KEY: Auth Wall / 401 / 403 / Login Detected
    PROCESS_TESTING_PHASE_1 --> PROCESS_TESTING_CONTINUE: No Auth Wall or Credential Reused
    WAITING_CRUCIAL_KEY --> PROCESS_TESTING_CONTINUE: Crucial Key Submitted (Ephemeral/Persistent) or Skipped
    PROCESS_TESTING_CONTINUE --> SHOW_REPORTING: Findings & Metrics Normalized
    SHOW_REPORTING --> EXPORT_REPORTING_INTO_DOCUMENT: Generate AI Document (.md / .pdf / .docx)
    EXPORT_REPORTING_INTO_DOCUMENT --> COMPLETED: Document Saved
    PROCESS_TESTING_PHASE_1 --> FAILED: Fatal Error
    PROCESS_TESTING_CONTINUE --> FAILED: Fatal Error
    START_TESTING --> CANCELLED: User Cancelled
    PROCESS_TESTING_PHASE_1 --> CANCELLED: User Cancelled
    WAITING_CRUCIAL_KEY --> CANCELLED: User Cancelled
    PROCESS_TESTING_CONTINUE --> CANCELLED: User Cancelled
```

### Stage-by-Stage Breakdown

1. **`START_TESTING`**:
   - Validates target URL, `allowed_scopes`, explicit authorization confirmation (`ScopeGuard` with DNS resolution & cloud metadata refusal), engine toggles, bounded rate (`rate_limit_rps` clamped by `AISEC_MAX_RATE_LIMIT_RPS`), VU/step/depth parameters, Crucial Key storage preference, and Pre-Test Document Export settings (format, language, sections, AI model/endpoint).
   - Creates or reuses a `Project` record and persists a `ScanJob` in PostgreSQL, then dispatches Phase 1 to the Taskiq worker.
2. **`PROCESS_TESTING_PHASE_1` (Discovery & Classification)**:
   - Discovers in-scope endpoints using the Web Scanner daemon, `DeepCrawler` (with a 2 MB streaming body cap via `fetch_capped`), `PlaywrightBrowserCrawler` (recursive DOM/link hover traversal, form/SPA interaction, live XHR interception, and optional `screencast`/`noVNC` visual monitoring), Rust Fast Crawler (`POST /run/discover`), imported HAR/XML traffic (`BurpAdapter`), and captured live traffic from `aisec-proxy` (`:17488`).
   - All crawler loops are paced by the shared `RateLimiter` token bucket and `CpuGovernor` (`AISEC_MAX_CPU_PERCENT`, default `90%`).
   - Passes all discovered traffic through `LogicRouter`, which:
     - Marks parameterized `GET` data endpoints (and form/JSON mutation payloads) as SQL probe candidates (`get_data`, `sqlmap_candidate`).
     - Detects authentication requirements (`401`, `403`, auth redirects, `WWW-Authenticate`, or password login forms) and collects trigger context.
     - Selects up to 3 high-value endpoints for load & stress testing.
3. **`WAITING_CRUCIAL_KEY` (Interactive Pause)**:
   - If authentication is required and no pre-selected persistent credential was attached, the worker pauses and broadcasts a WebSocket event (`state_change`) to the UI.
   - The UI opens `CrucialKeyModal`, allowing the user to supply `username/password` (optionally with a JSON/form `login_endpoint` for automatic token/cookie exchange), `bearer_token`, `cookie`, or `custom_headers`, or skip authentication.
   - Two storage modes are enforced:
     - **Ephemeral**: AES-256-GCM encrypted in Redis with a short TTL only; never written to PostgreSQL and wiped immediately in `finally:` after Phase 2 finishes, fails, or is cancelled.
     - **Persistent**: AES-256-GCM encrypted and stored in `project_credentials` for reuse across future scans.
4. **`PROCESS_TESTING_CONTINUE` (Phase 2 — Authenticated Deep & Load Testing)**:
   - Resolves credentials (and runs `exchange_login_credentials` if a `login_endpoint` was provided without an explicit token/cookie).
   - Registers all secret values with `LogRedactor` (`***REDACTED***` when redaction is enabled) and streams sanitized logs via `BufferedLogSink` over WebSocket.
   - Runs authenticated active web checks, bounded SQL probing (`sqlmap` via `0600` `request.ini` + `rust-inject` on `LogicRouter`-selected data endpoints), and multi-step ramping Load & Stress testing (`k6` piped over stdin in `aisec-runners` `:17490`) capturing step-by-step breaking points, per-URL breakdowns, throughput, bandwidth, HTTP `429` counts, and latency percentiles (`avg`, `min`, `med`, `max`, `p90`, `p95`).
5. **`SHOW_REPORTING` (Normalization & DevTools Workbench)**:
   - `ReportNormalizer` deduplicates, sorts by severity (`CRITICAL` to `INFO`), masks all sensitive data through `LogRedactor`, and builds `UnifiedReportSchema`.
   - Results render in the DevTools-style UI (`Issues`, `Site Map & Network` + `Repeater` / `Decoder` / `Comparer`, `Load & Performance`, `Console & Errors`).
6. **`EXPORT_REPORTING_INTO_DOCUMENT` -> `COMPLETED`**:
   - `ReportBuilder` sends the redacted `UnifiedReportSchema` JSON to the configured AI Endpoint (Cloud OpenAI-compatible/Gemini or Local Ollama/LM Studio/vLLM) with strict anti-hallucination grounding rules.
   - If the AI endpoint is unreachable, a deterministic grounded fallback builds the Markdown report directly from verified scan data.
   - Exporters render `.md`, `.pdf` (ReportLab), or `.docx` (`python-docx`) files ready for preview and download.

---

## 2. Container & Service Architecture

```mermaid
flowchart LR
    User["Browser / User (UI :17400)"] <-->|"HTTP / WS"| FE["Frontend (Next.js 15)"]
    FE -->|"/api/* Server Proxy"| API["Backend API (FastAPI :17410)"]
    User -.->|"Optional Proxy (:17488)"| Proxy["aisec-proxy (Rust Hyper)"]
    API <--> DB[("PostgreSQL 16")]
    API <--> Redis[("Redis 7")]
    Redis <--> Worker["Taskiq Worker (Python)"]
    Worker -->|"REST API (:17480)"| ZAP["Web Scanner Daemon"]
    Worker -->|"X-Runner-Token (:17490)"| Runners["aisec-runners (Rust Axum)"]
    Worker -->|"X-Runner-Token (:17489)"| Proxy
    Worker -->|"Redacted JSON"| AI["External / Local AI Endpoint"]
    ZAP --> Target["Authorized Target App"]
    Runners --> Target
    Proxy --> Target
```

### Network & Port Allocation

All host-exposed ports use the uncommon `174xx` range to prevent collisions with local dev tools:

| Component | Technology | Internal Port | Host Port | Role |
|---|---|---|---|---|
| **Frontend** | Next.js 15 + TypeScript + Tailwind | `17400` | `17400` | Web dashboard, `AdminTokenGate`, DevTools viewer, Visual Browser pane, `/api/*` server proxy |
| **Backend API** | Python 3.11 + FastAPI + SQLAlchemy | `17410` | `17410` | REST API, WebSocket hub, admin auth, CPU/GPU governors, state orchestration, exporters |
| **Worker** | Taskiq + Redis broker | — | — | Async Phase 1 & Phase 2 execution (+ optional on-demand `noVNC` `:17495`) |
| **Runners** | Rust (Axum + Tokio) + `k6` + `sqlmap` | `17490` | — | Bounded load/SQL execution, `rust-inject`, fast HTTP discovery, HAR/XML parser |
| **Proxy** | Rust (Hyper + Tokio + Axum) | `17488` / `17489` | `17488` (localhost) | Fail-closed live HTTP/CONNECT intercepting proxy + control API |
| **Web Scanner** | Headless Web Scanner Daemon | `17480` | — | Spider, AJAX spider, passive & active web scanning |
| **Database** | PostgreSQL 16 | `5432` | — | Persistent scans, findings, network traces, encrypted keys & admin token |
| **Cache / Broker** | Redis 7 | `6379` | — | Task queue, WebSocket pub/sub, Ephemeral secret TTL vault |
| **Local AI (Opt)** | Ollama (`--profile local-ai`) | `11434` | `11434` (localhost) | Optional containerized local LLM endpoint for offline AI report export |
