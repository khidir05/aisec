# Folder & File Structure

Below is the verified repository structure of `b:\spr\aisec` (excluding local virtual environments, `node_modules`, build caches, local SQLite test DBs, and generated `exports/` artifacts).

```text
aisec/
├── .env.example                            # Environment variable template (ports, crypto keys, AI endpoint, limits)
├── .gitignore                              # Excludes .env, .venv, node_modules, .next, *.db, exports/
├── README.md                               # Project overview, installation options, ports, and documentation index
├── docker-compose.yml                      # Full local/build Compose stack (builds backend, frontend, runners, proxy)
├── docker-compose.dist.yml                 # Distribution Compose stack pulling pre-built GHCR images (no source needed)
├── docker-compose.test-target.yml          # Optional safe local Juice Shop test target (:17430)
├── install.sh                              # One-line Linux/macOS installer (pre-built image or Dockerfile mode)
├── install.ps1                             # Windows PowerShell installer (pre-built image or Dockerfile mode)
│
├── .github/
│   └── workflows/
│       └── publish-images.yml              # GitHub Actions multi-arch Docker image publisher to GHCR
│
├── docs/                                   # Project architecture, product, requirements, and structure docs
│   ├── 01-architecture-and-flow.md
│   ├── 02-product-concept.md
│   ├── 03-product-requirements.md
│   └── 04-folder-and-file-structure.md
│
├── backend/                                # Python 3.11 FastAPI Orchestrator & Taskiq Worker
│   ├── .dockerignore
│   ├── Dockerfile
│   ├── alembic.ini                         # Alembic migration configuration
│   ├── pyproject.toml                      # Pytest configuration
│   ├── requirements.txt                    # Python dependencies
│   ├── alembic/
│   │   ├── env.py                          # Async SQLAlchemy Alembic runner
│   │   ├── script.py.mako
│   │   └── versions/
│   │       ├── 0001_initial_schema.py      # Initial tables (projects, scan_jobs, findings, credentials, etc.)
│   │       └── 0002_add_redact_setting.py  # Adds redact_sensitive_data toggle to app_settings
│   ├── app/
│   │   ├── main.py                         # FastAPI routes, WebSocket stream, Repeater, Proxy control, Admin auth
│   │   ├── worker.py                       # Taskiq Redis broker & async dispatch fallback
│   │   ├── ai/
│   │   │   ├── provider.py                 # OpenAI-compatible AI endpoint client (Cloud & Local)
│   │   │   ├── report_builder.py           # Anti-hallucination prompt builder + deterministic fallback
│   │   │   └── exporters.py                # Renders Markdown (.md), PDF (.pdf), and DOCX (.docx)
│   │   ├── core/
│   │   │   ├── auth_exchange.py            # Automated JSON/Form login exchange for JWT/Cookie extraction
│   │   │   ├── config.py                   # Pydantic Settings loaded from environment/.env
│   │   │   ├── events.py                   # WebSocket & Redis Pub/Sub live event hub
│   │   │   ├── scope_guard.py              # Target scope allowlist & parameter clamping guardrails
│   │   │   ├── security.py                 # SecretVault (AES-256-GCM), EphemeralKeyStore, LogRedactor
│   │   │   └── state_machine.py            # ScanState enum and valid state transitions
│   │   ├── db/
│   │   │   └── session.py                  # Async SQLAlchemy engine, init_db, dispose_db, get_db
│   │   ├── models/
│   │   │   └── entities.py                 # ORM models (Project, ScanJob, Finding, NetworkEvent, ScanLog, etc.)
│   │   ├── orchestrator/
│   │   │   ├── logic_router.py             # Classifies endpoints (GET data -> SQL probe, auth wall, load targets)
│   │   │   ├── normalizer.py               # Normalizes all tool outputs into UnifiedReportSchema
│   │   │   └── pipeline.py                 # Phase 1, Crucial Key pause, Phase 2, export & BufferedLogSink
│   │   ├── runners/
│   │   │   ├── base_runner.py              # BaseRunner interface & RunnerResult container
│   │   │   ├── browser_crawler.py          # Playwright real-browser SPA crawler, auto-login & XHR interceptor
│   │   │   ├── burp_adapter.py             # HAR & XML traffic/issue importer (+ optional REST hook)
│   │   │   ├── crawler.py                  # Deep recursive HTTP crawler, JS path extractor & passive checks
│   │   │   ├── k6_runner.py                # Load/spike/429 script generator & percentile summary parser
│   │   │   ├── proxy_adapter.py            # Syncs scope & pulls captured traffic from Rust aisec-proxy
│   │   │   ├── sqlmap_runner.py            # Bounded SQL injection probe runner & output parser
│   │   │   └── zap_runner.py               # Web Scanner daemon integration + Playwright/DeepCrawler fallback
│   │   └── schemas/
│   │       └── finding.py                  # Pydantic request/response & UnifiedReportSchema definitions
│   └── tests/
│       └── test_core_and_pipeline.py       # Unit & end-to-end integration test suite (pytest)
│
├── frontend/                               # Next.js 15 + React 19 + TypeScript + Tailwind CSS UI
│   ├── .dockerignore
│   ├── .eslintrc.json
│   ├── DESIGN.md                           # Visual direction, color palette, and UI craftsmanship notes
│   ├── Dockerfile
│   ├── next.config.mjs
│   ├── next-env.d.ts
│   ├── package.json
│   ├── package-lock.json
│   ├── postcss.config.mjs
│   ├── tailwind.config.ts
│   ├── tsconfig.json
│   ├── public/
│   │   └── logo/                           # Brand icons (favicon logo.ico, navbar 7.png, variants 1.png..8.png)
│   └── src/
│       ├── app/
│       │   ├── globals.css                 # Theme CSS variables (light/dark) and focus styles
│       │   ├── layout.tsx                  # Root layout, favicon metadata (/logo/logo.ico), TopNav wrapper
│       │   ├── page.tsx                    # Dashboard: scan list, status pills, individual delete & clear history
│       │   ├── api/[...path]/route.ts      # Server-side Next.js API proxy forwarding /api/* to backend
│       │   ├── scans/
│       │   │   ├── new/page.tsx            # Start Testing form + HAR/XML upload + Pre-test AI & report config
│       │   │   └── [id]/page.tsx           # Live Scan workspace, WebSocket sync, CrucialKeyModal, delete scan
│       │   └── settings/page.tsx           # Global AI endpoint config, admin token, Rust proxy & saved keys
│       ├── components/
│       │   ├── CrucialKeyModal.tsx         # Interactive credential modal (Ephemeral vs Persistent + Auto-Login)
│       │   ├── DevToolsViewer.tsx          # Issues, Site Map + Repeater/Decoder/Comparer, Load & Perf, Console
│       │   ├── ReportExporter.tsx          # AI report trigger, Markdown preview & .MD/.PDF/.DOCX download
│       │   ├── ScanStepper.tsx             # 6-stage visual workflow progress indicator
│       │   └── TopNav.tsx                  # Navbar with /logo/7.png icon, links, and Light/Dark toggle
│       └── lib/
│           ├── api.ts                      # Typed fetch client, dynamic host/WS resolution & token headers
│           └── types.ts                    # TypeScript interfaces matching backend schemas
│
├── proxy/                                  # Rust HTTP/CONNECT Intercepting Proxy (aisec-proxy)
│   ├── .dockerignore
│   ├── Cargo.toml
│   ├── Dockerfile
│   └── src/
│       └── main.rs                         # Hyper HTTP/CONNECT proxy (:17488) + Axum control API (:17489)
│
└── runners-image/                          # Rust Execution & Discovery Service (aisec-runners)
    ├── .dockerignore
    ├── Cargo.toml
    ├── Dockerfile                          # Multi-stage Rust builder + k6 & sqlmap runtime
    └── src/
        ├── main.rs                         # Axum service (:17490) with constant-time auth & zeroize cleanup
        ├── scanner.rs                      # Concurrent HTTP discovery & quick-xml/serde_json HAR/XML parser
        └── security.rs                     # Secret redaction & URL scope enforcement in Rust
```
