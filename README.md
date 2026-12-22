# aisec

**aisec** is a self-hosted automated application security and load-testing platform (`Web + Docker`). It combines deep web crawling, live HTTP/CONNECT proxy traffic capture, SQL injection probing, high-concurrency load testing, pause-and-resume authenticated scanning (**Crucial Key**), and AI-assisted report export behind a unified web dashboard.

---

## Key Capabilities

- **6-Stage Automated Testing Pipeline**  
  Guided state-machine execution from target configuration to final report export:
  1. **Start Testing** — Target URL, scope allowlist, authorization confirmation, engine toggles, rate limits, Crucial Key policy, and pre-test AI report preferences.
  2. **Process Testing (Phase 1)** — Unauthenticated reconnaissance via spidering, browser-based SPA crawling, HTTP proxy capture, and intelligent endpoint routing (`LogicRouter`).
  3. **Inputting Crucial Key** — Pauses automatically when an authentication wall or login flow is detected, allowing the operator to supply credentials (`Ephemeral` memory/Redis wipe or `Persistent Encrypted` AES-256-GCM storage) or skip authentication.
  4. **Process Testing (Phase 2)** — Resumes deeper security auditing, SQL injection checks, and load testing across discovered and authenticated endpoints.
  5. **Show Reporting** — Real-time WebSocket terminal logs, categorized security findings, captured site map & network traffic inspection, and latency/throughput performance metrics.
  6. **Export Reporting Into Document** — Grounded AI-assisted report synthesis (supporting cloud or local OpenAI-compatible endpoints) exported to Markdown, HTML, JSON, or DOCX.

- **Zero-Leak Credential & Secret Hygiene**  
  - Ephemeral Crucial Keys live strictly in memory/Redis during execution and are wiped immediately afterward.  
  - Persistent project keys are encrypted at rest with AES-256-GCM.  
  - Optional sensitive-data redaction masks credentials (`***REDACTED***`) across terminal logs, persisted scan artifacts, and AI prompts.

- **Self-Hosted & Single-Command Deployment**  
  Designed for isolated Docker Compose deployment using high, collision-free `174xx` default host ports, with no telemetry or mandatory cloud dependencies.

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
| **Frontend Web UI** | Next.js / React / Tailwind CSS | Dashboard, Start Testing wizard, Crucial Key modal, real-time log viewer, findings/performance tabs, and AI Settings (`17400`). Also proxies `/api/*` server-side to the backend. |
| **Backend & Orchestrator** | Python (FastAPI, SQLAlchemy, Alembic, Redis, WebSockets) | Scan lifecycle state machine, scope validation, endpoint routing, AES-256-GCM secret management, redaction, and AI report export (`17410`). |
| **Security & Load Runners** | Rust runner service, Python crawlers, Playwright, sqlmap, k6 | High-concurrency runner execution (`17489`/`17490`), SPA & HTTP discovery, SQL injection testing, and load testing. |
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
python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
# Paste the generated key into AISEC_ENCRYPTION_KEY in .env
docker compose up --build -d
```

### Option 3: Include Optional Local Test Target

An optional local vulnerable target service can be started on port `17430` for safe smoke testing inside your own environment. See [docker-compose.yml](docker-compose.yml) and [docs/01-architecture-and-flow.md](docs/01-architecture-and-flow.md) for service configuration details.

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

Push to `main` or tag a release (`v*`) on GitHub to trigger `.github/workflows/publish-images.yml`, which builds and publishes `aisec-backend`, `aisec-frontend`, `aisec-runners`, and `aisec-proxy` to `ghcr.io/khidir05/...`.

---

## Licence

aisec is licensed under the [Apache License, Version 2.0](LICENSE).

Unless you state otherwise, a contribution you intentionally submit for inclusion in this project is licensed under the same terms, as set out in section 5 of the licence.
