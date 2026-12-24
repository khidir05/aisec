# aisec

**aisec** is a self-hosted automated application security and load-testing platform (`Web + Docker`). It combines deep web crawling, live HTTP/CONNECT proxy traffic capture, SQL injection probing, high-concurrency load testing, pause-and-resume authenticated scanning (**Crucial Key**), and AI-assisted report export behind a unified web dashboard.

---

## Key Capabilities

- **6-Stage Automated Testing Pipeline**  
  Guided state-machine execution from target configuration to final report export:
  1. **Start Testing** — Target URL, scope allowlist, authorization confirmation, engine toggles, per-scan rate limit (`AISEC_MAX_RATE_LIMIT_RPS`), multi-step VU ramping (`steps`), Crucial Key policy, and pre-test AI report preferences.
  2. **Process Testing (Phase 1)** — Unauthenticated reconnaissance via spidering, Playwright SPA/hover/click browser crawling (with optional live CDP Screencast or `noVNC` visual monitor), live Rust HTTP/CONNECT proxy capture, and intelligent endpoint routing (`LogicRouter`).
  3. **Inputting Crucial Key** — Pauses automatically when an authentication wall or login flow is detected, allowing the operator to supply credentials (`Ephemeral` memory/Redis wipe or `Persistent Encrypted` AES-256-GCM storage) or skip authentication.
  4. **Process Testing (Phase 2)** — Resumes deeper authenticated security auditing, SQL injection probing (`sqlmap` with `0600` config isolation + `rust-inject`), and step-ramping load & breaking-point testing (`k6` piped over stdin).
  5. **Show Reporting** — Real-time WebSocket terminal logs, categorized security findings, captured site map & network traffic inspection (plus Repeater, Decoder, and Comparer), and per-step / per-URL latency & throughput metrics.
  6. **Export Reporting Into Document** — Grounded AI-assisted report synthesis (supporting Cloud OpenAI-compatible/Gemini or Local Ollama/LM Studio/vLLM endpoints) exported to Markdown (`.md`), PDF (`.pdf`), or DOCX (`.docx`).

- **Zero-Leak Credential & Secret Hygiene**  
  - Ephemeral Crucial Keys live strictly in memory/Redis during execution and are wiped immediately afterward.  
  - Persistent project keys and generated admin tokens are encrypted at rest with `AES-256-GCM` (requiring a valid `AISEC_ENCRYPTION_KEY`).  
  - Sensitive-data redaction masks credentials (`***REDACTED***`) by default across logs, traces, findings, and AI prompts, with an optional raw unredacted view toggle in **AI & Settings**.

- **Adaptive CPU Guardrail, GPU Acceleration & Visual Browser**  
  - `CpuGovernor` keeps worker concurrency and crawler loops below `AISEC_MAX_CPU_PERCENT` (default `90%`).  
  - Hardware GPU detection (`AISEC_GPU_MODE=auto|gpu|cpu`) and [docker-compose.gpu.yml](docker-compose.gpu.yml) accelerate Playwright Chromium on Intel Iris/UHD/Arc, AMD Radeon (`/dev/dri`), and NVIDIA GPUs.  
  - Optional live browser inspection supports lightweight CDP screencasts (`screencast`) or an on-demand `noVNC` virtual display (`novnc`).

- **Self-Hosted & Single-Command Deployment**  
  Designed for isolated Docker Compose deployment using high, collision-free `174xx` default host ports, optional local Ollama profile (`--profile local-ai`), and zero mandatory cloud dependencies.

---

## Documentation

Detailed English documentation is available in [`docs/`](docs/):

| Document | Description |
|---|---|
| [01 — Architecture & System Flow](docs/01-architecture-and-flow.md) | Six-stage `ScanState` state machine, Phase 1/Phase 2 execution flow, container topology diagrams, and internal/external port mapping. |
| [02 — Product Concept](docs/02-product-concept.md) | Product vision, problem statement, target audience, core pillars, Crucial Key security model, grounded AI reporting, and distribution approach. |
| [03 — Product Requirements](docs/03-product-requirements.md) | Functional requirements (`FR-01`–`FR-10`) and non-functional requirements (`NFR-01`–`NFR-06`) mapped to implemented codebase modules. |
| [04 — Folder & File Structure](docs/04-folder-and-file-structure.md) | Complete repository directory tree and file-by-file breakdown across root deployment scripts, backend services, Rust/Python/Go runners, proxy, and frontend UI. |

---

## Architecture Overview

| Component | Stack | Role |
|---|---|---|
| **Frontend Web UI** | Next.js / React / Tailwind CSS | Dashboard, Start Testing wizard, Admin Token gate, Crucial Key modal, DevTools viewer, Live Visual Browser pane, Local AI selector/terminal, and AI Settings (`17400`). Also proxies `/api/*` server-side to the backend. |
| **Backend & Orchestrator** | Python (FastAPI, SQLAlchemy, Alembic, Redis, WebSockets) | Scan lifecycle state machine, scope & DNS guardrails, CPU/GPU governors, endpoint routing, AES-256-GCM secret management, redaction, and AI report export (`17410`). |
| **Security & Load Runners** | Rust runner service, Python crawlers, Playwright, sqlmap, k6 | Concurrent runner execution (`17489`/`17490`), SPA/hover discovery, `rust-inject`, `0600`-isolated SQL probing, and step-ramping load testing. |
| **Live Traffic Proxy** | Rust (`axum` / `hyper`) | Live HTTP & HTTPS `CONNECT` traffic interception (`17488`). |
| **Spider Daemon** | OWASP ZAP headless daemon | Traditional and AJAX spidering inside the isolated Compose network (`17480`). |
| **Data & State Stores** | PostgreSQL (`5432`) & Redis (`6379`) | Persistent scan history, findings, encrypted project credentials, and ephemeral Crucial Key/state queues. |

---

## Installation Options

### Option 1: One-Line Install with Pre-Built Images (No Source Code Required)

End users only download `docker-compose.yml` + `.env` and run pre-built container images:

```bash
curl -fsSL https://raw.githubusercontent.com/khidir05/aisec/main/install.sh | bash
```

Or deploy manually using [docker-compose.dist.yml](docker-compose.dist.yml):

Create a `.env` next to it first (start from [.env.example](.env.example)) with a random `AISEC_ENCRYPTION_KEY` and `AISEC_RUNNER_TOKEN`; the proxy refuses to start with the placeholder token.

```bash
docker compose -f docker-compose.dist.yml up -d
```

### Option 2: Build Directly from `Dockerfile`

```bash
AISEC_INSTALL_MODE=dockerfile curl -fsSL https://raw.githubusercontent.com/khidir05/aisec/main/install.sh | bash
```

Or build from a local repository clone:

```bash
cp .env.example .env
python3 -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
# Paste the generated key into AISEC_ENCRYPTION_KEY in .env
python3 -c "import secrets; print(secrets.token_urlsafe(24))"   # AISEC_RUNNER_TOKEN (required by proxy)
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # AISEC_ADMIN_TOKEN (optional: backend generates one if empty)
docker compose up --build -d
```

Optional overlays and profiles:

```bash
# Hardware GPU acceleration for Playwright Chromium (Intel Iris / AMD / NVIDIA)
docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d

# Built-in local Ollama runtime container (127.0.0.1:11434)
docker compose --profile local-ai up -d ollama
```

### Option 3: Include Optional Local Test Target

An optional local vulnerable target service can be started on port `17430` for safe smoke testing inside your own environment. See [docker-compose.yml](docker-compose.yml) and [docs/01-architecture-and-flow.md](docs/01-architecture-and-flow.md) for service configuration details.

---

## Access Control and Safety Defaults

- **Admin token.** The dashboard and API require `AISEC_ADMIN_TOKEN`. The installers generate one and print it once; the dashboard asks for it on first visit. If it is left empty, the backend generates one, logs it once, and `docker compose exec backend python -m app.core.admin_auth` shows it again.
- **Running open.** `AISEC_ALLOW_UNAUTHENTICATED=true` turns authentication off. Anyone who can reach ports `17400`/`17410` can then control the scanner, so use it only on an isolated machine. The web terminal and local-AI installer stay disabled in this mode.
- **Other hosts.** The browser UI works from any host through the frontend's own `/api` proxy. Scripts or pages calling port `17410` cross-origin must be listed in `CORS_ORIGINS`.
- **Web terminal.** Off by default. `AISEC_ENABLE_WEB_TERMINAL=true` enables an allowlisted set of local-AI commands (`ollama`, `pip install` for vLLM / llama-cpp-python); there is no shell.
- **Rate limit.** Each scan sends at most `rate_limit_rps` requests per second to the target (default 10, capped by `AISEC_MAX_RATE_LIMIT_RPS`). Raise it in the scan wizard when load testing for a breaking point. The limit is per scan, not global, and does not cover the manual Repeater.
- **Proxy.** Port `17488` is published on `127.0.0.1` only, and forwards nothing until a scan (or `AISEC_PROXY_ALLOWED_SCOPES`) puts the host in scope.
- **Cloud metadata.** Link-local and cloud metadata addresses are always refused as targets.
- **Encryption key.** The backend refuses to start without a real `AISEC_ENCRYPTION_KEY` (the installers generate one). Saved credentials are encrypted with it, so changing it means re-entering stored API keys and Crucial Keys.
- **Crawler body cap.** The crawler streams responses and stops after 2 MB per body, so an enormous or slow-drip target cannot exhaust worker memory.

### Upgrading an existing install

1. Run the installer again (or `git pull && docker compose up --build -d`). Nothing locks you out: an `.env` without `AISEC_ADMIN_TOKEN` gets one generated and printed once (also stored in `.env`; `docker compose exec backend python -m app.core.admin_auth` shows it), and a missing or placeholder `AISEC_ENCRYPTION_KEY`/`AISEC_RUNNER_TOKEN` is generated/rotated for you.
2. If your `AISEC_ENCRYPTION_KEY` was unset before, credentials saved by the old fallback encryption must be re-entered once.
3. Point your browser at the dashboard and enter the admin token when prompted.

---

## Default Ports (Collision-Free `174xx` Range)

All user-facing and proxy ports default to the `174xx` range to avoid collisions with existing local services:

| Service | Default Host Port | Environment Variable |
|---|---|---|
| Frontend Web UI | `17400` | `AISEC_WEB_PORT` |
| Backend FastAPI + WebSocket | `17410` | `AISEC_API_PORT` |
| Optional Local Test Target | `17430` | `AISEC_TEST_TARGET_PORT` |
| Live Traffic Proxy | `17488` | `AISEC_PROXY_PORT` |

Internal-only Docker network services (`postgres:5432`, `redis:6379`, `zap:17480`, and runner services `17489`/`17490`) communicate over the isolated Compose network.

---

## Publishing Pre-Built Images (For Maintainers)

CI runs the backend tests, lint and `cargo test` on every push and pull request, and images are published only when they pass. Pushes to `main` publish `ghcr.io/khidir05/aisec-{backend,frontend,runners,proxy}:main`; tagging a release (`v*`) publishes that version and moves `:latest`, which the installers pull by default.

---

## Licence

aisec is licensed under the [Apache License, Version 2.0](LICENSE).

Unless you state otherwise, a contribution you intentionally submit for inclusion in this project is licensed under the same terms, as set out in section 5 of the licence.
