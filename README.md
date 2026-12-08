# aisec

Self-hosted automated application security and performance testing platform (`Web + Docker`) with built-in discovery, live HTTP/CONNECT proxy capture, SQL injection probing, high-concurrency load testing, and AI-assisted document export.

## Installation Options (Like Grafana / Jenkins)

### Option 1: One-Line Install with Pre-Built Images (No Source Code Required)
End users only get `docker-compose.yml` + `.env` and run pre-built container images:
```bash
curl -fsSL https://raw.githubusercontent.com/khidir05/aisec/main/install.sh | bash
```
Or manually with [docker-compose.dist.yml](docker-compose.dist.yml):
```bash
docker compose -f docker-compose.dist.yml up -d
```

### Option 2: Build Directly from `Dockerfile`
```bash
AISEC_INSTALL_MODE=dockerfile curl -fsSL https://raw.githubusercontent.com/khidir05/aisec/main/install.sh | bash
```
Or from a local clone:
```bash
cp .env.example .env
python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
# Paste the generated key into AISEC_ENCRYPTION_KEY in .env
docker compose up --build -d
```

## Uncommon Default Ports (Collision-Free)

| Service | Default Port | Variable |
|---|---|---|
| Frontend Web UI | `17400` | `AISEC_WEB_PORT` |
| Backend FastAPI + WebSocket | `17410` | `AISEC_API_PORT` |
| Optional Juice Shop Test Target | `17430` | `AISEC_TEST_TARGET_PORT` |
| Live Traffic Proxy | `17488` | `AISEC_PROXY_PORT` |

## Publishing Pre-Built Images (For Maintainers)
Push to `main` or tag `v*` on GitHub to trigger `.github/workflows/publish-images.yml`, which publishes `aisec-backend`, `aisec-frontend`, `aisec-runners`, and `aisec-proxy` to `ghcr.io/khidir05/...`.
