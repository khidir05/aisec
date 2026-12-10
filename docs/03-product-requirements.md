# Product Requirements Document (PRD)

## 1. Functional Requirements

| ID | Requirement | Implementation Status & Reference |
|---|---|---|
| **FR-01** | **Scan Configuration & Pre-Test Setup**: Users must be able to define project name, target URL, allowed scope hosts/prefixes, explicit authorization confirmation, engine toggles, bounded load/probe limits, Crucial Key default mode, and pre-test AI/report export configuration before launching a scan. | Implemented in `frontend/src/app/scans/new/page.tsx` and `StartScanRequest` (`backend/app/schemas/finding.py`). |
| **FR-02** | **Scope Enforcement (`ScopeGuard`)**: All crawling, SQL probing, load testing, auto-login exchange, and manual Repeater replays must reject out-of-scope URLs and require explicit authorization confirmation. | Implemented in `backend/app/core/scope_guard.py`, `backend/app/main.py` (`/api/tools/repeater`), and Rust runners (`runners-image/src/security.rs`). |
| **FR-03** | **Automated Phase 1 Discovery & Traffic Ingestion**: Phase 1 must support web crawling (HTML + SPA/AJAX + Playwright browser crawler + deep recursive crawler), live Rust HTTP/CONNECT proxy capture (`:17488`), and HAR/XML traffic file upload or paste. | Implemented in `zap_runner.py`, `browser_crawler.py`, `crawler.py`, `burp_adapter.py`, `proxy_adapter.py`, and `proxy/src/main.rs`. |
| **FR-04** | **Deterministic `LogicRouter`**: Phase 1 traffic must be classified automatically to filter static assets, queue parameterized `GET` data endpoints for SQL probing, select critical endpoints for load testing, and detect auth walls (`401`, `403`, auth redirects, login forms). | Implemented in `backend/app/orchestrator/logic_router.py`. |
| **FR-05** | **Interactive Crucial Key Pause/Resume & Auto-Login**: On auth-wall detection, the job must transition to `WAITING_CRUCIAL_KEY`, notify the UI via WebSocket, accept credentials/tokens/cookies (including optional JSON/form login exchange), support **Ephemeral** vs. **Persistent** storage, or allow unauthenticated skip. | Implemented in `CrucialKeyModal.tsx`, `auth_exchange.py`, `security.py`, and `pipeline.py`. |
| **FR-06** | **Phase 2 Authenticated Testing & Bounded Execution**: Phase 2 must run authenticated web checks, bounded non-destructive SQL injection probing (`risk`/`level` clamped), and load/stress testing exporting `vus`, `vus_max`, `http_reqs`, `iterations`, `data_received`, `data_sent`, `HTTP 429` counts, and `avg/min/med/max/p90/p95` timing breakdowns. | Implemented in `pipeline.py`, `sqlmap_runner.py`, `k6_runner.py`, and `runners-image/src/main.rs`. |
| **FR-07** | **Unified Reporting & DevTools Workbench**: Normalized findings, Site Map endpoints, load metrics, and redacted console logs must appear in a tabbed DevTools UI with severity/module filters, **Repeater**, **Decoder**, and **Comparer**. | Implemented in `normalizer.py` and `frontend/src/components/DevToolsViewer.tsx`. |
| **FR-08** | **AI Document Export & Fallback**: Users must be able to generate and download `.md`, `.pdf`, and `.docx` reports via configurable Cloud or Local AI endpoints, with deterministic grounded fallback if the AI endpoint is offline. | Implemented in `ai/provider.py`, `ai/report_builder.py`, `ai/exporters.py`, and `ReportExporter.tsx`. |
| **FR-09** | **Scan History & Credential Management**: Users must be able to view scan history, delete individual scans, clear scan history (cleaning DB rows, ephemeral keys, and exported files), and delete saved persistent credentials. | Implemented in `main.py` (`DELETE /api/scans/{id}`, `DELETE /api/scans`, `DELETE /api/credentials/{id}`), `page.tsx`, `[id]/page.tsx`, and `settings/page.tsx`. |
| **FR-10** | **White-Labeled Interface & Custom Branding**: User-facing UI copy and navigation must present `aisec` module names without exposing third-party tool branding, using custom icons (`/logo/logo.ico` and `/logo/7.png`). | Implemented across `frontend/src/`. |

---

## 2. Non-Functional Requirements

| ID | Category | Requirement |
|---|---|---|
| **NFR-01** | **Secret Protection & Zero-Leak** | All secret fields (`password`, `bearer_token`, `cookie`, `custom_headers`) must be encrypted at rest (`AES-256-GCM`), masked as `***REDACTED***` across logs/network events/AI payloads (when redaction is enabled), zeroized in Rust runner buffers, and wiped immediately after Phase 2 in Ephemeral mode. |
| **NFR-02** | **Non-Destructive Safety Caps** | Load VUs/duration and SQL probe `risk`/`level` must be clamped server-side (`AISEC_MAX_K6_VUS`, `AISEC_MAX_K6_DURATION_SECONDS`, `AISEC_MAX_SQLMAP_RISK`, `AISEC_MAX_SQLMAP_LEVEL`). Forced DB dumping/exploitation flags are strictly excluded. |
| **NFR-03** | **Performance & Concurrency** | High-throughput proxy forwarding, traffic parsing (HAR/XML), fast HTTP discovery, and subprocess supervision run in compiled Rust (`Axum`, `Hyper`, `Tokio`), while scan logs stream asynchronously with batched DB writes (`BufferedLogSink`). |
| **NFR-04** | **Port Isolation** | Default host-exposed ports must use the uncommon `174xx` range (`17400`, `17410`, `17430`, `17488`) and remain overridable via `.env`. |
| **NFR-05** | **Self-Hosted Portability** | Deployable via one-line pre-built image installer (`install.sh` / `install.ps1` + `docker-compose.dist.yml`) or local `Dockerfile` build (`docker-compose.yml`), with optional `AISEC_ADMIN_TOKEN` API/WebSocket protection. |
| **NFR-06** | **UI Resilience & Accessibility** | Every data view provides loading, empty, and error states; supports Light/Dark themes; supports keyboard navigation (`Tab`, `Enter`, `Escape` on modals) with visible focus outlines. |
