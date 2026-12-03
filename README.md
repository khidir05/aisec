# aisec

Self-hosted automated security and performance testing platform (`Web + Docker`) integrating OWASP ZAP, Rust HTTP/CONNECT Intercepting Proxy, Burp traffic import + built-in Workbench (Site Map, Repeater, Decoder, Comparer), `sqlmap`, Grafana `k6`, and AI-assisted document export.

## Uncommon Default Ports (Collision-Free for Open-Source Deployments)

All host-exposed ports default to the `174xx` block and can be overridden in `.env`:

| Service | Default Port | Variable |
|---|---|---|
| Frontend Web UI | `17400` | `AISEC_WEB_PORT` |
| Backend FastAPI + WebSocket | `17410` | `AISEC_API_PORT` |
| Optional Juice Shop Test Target | `17430` | `AISEC_TEST_TARGET_PORT` |
| Rust Intercepting Proxy (`aisec-proxy`) | `17488` | `AISEC_PROXY_PORT` |

Internal Docker-only ports (not exposed to host): OWASP ZAP (`17480`), Rust Proxy Control (`17489`), Rust Runners (`17490`), PostgreSQL (`5432`), Redis (`6379`).

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` and set a 32-byte base64 key for `AISEC_ENCRYPTION_KEY`:
   ```bash
   cp .env.example .env
   python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
   ```
2. Configure your AI endpoint in `.env` (or later via the **AI & Settings** UI):
   - Local Ollama: `AI_DEFAULT_BASE_URL=http://host.docker.internal:11434/v1`
   - Cloud OpenAI-compatible: `AI_DEFAULT_BASE_URL=https://api.openai.com/v1` + `AI_DEFAULT_API_KEY=...`
3. Start the stack:
   ```bash
   docker compose up --build -d
   ```
   Optional safe local test target (OWASP Juice Shop on port `17430`):
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.test-target.yml up -d
   ```
4. Open the UI at `http://localhost:17400` (Backend API at `http://localhost:17410`, Rust Proxy at `127.0.0.1:17488`).
