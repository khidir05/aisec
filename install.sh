#!/usr/bin/env bash
set -euo pipefail

# aisec Self-Hosted Installer (Linux / macOS)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/khidir05/aisec/main/install.sh | bash
# Options:
#   AISEC_INSTALL_MODE=image|dockerfile   (default: image)
#   AISEC_DIR=/opt/aisec                  (default: $HOME/aisec)
#   AISEC_REPO_URL=https://github.com/khidir05/aisec.git
#   AISEC_RAW_BASE=https://raw.githubusercontent.com/khidir05/aisec/main
#   AISEC_ALLOW_UNAUTHENTICATED=true      (run an OPEN dashboard: no admin token is generated)

AISEC_DIR="${AISEC_DIR:-$HOME/aisec}"
AISEC_INSTALL_MODE="${AISEC_INSTALL_MODE:-}"
AISEC_REPO_URL="${AISEC_REPO_URL:-https://github.com/khidir05/aisec.git}"
AISEC_RAW_BASE="${AISEC_RAW_BASE:-https://raw.githubusercontent.com/khidir05/aisec/main}"
AISEC_ALLOW_UNAUTHENTICATED="${AISEC_ALLOW_UNAUTHENTICATED:-false}"
NEW_ADMIN_TOKEN=""

echo "========================================"
echo "  aisec Self-Hosted Installer"
echo "========================================"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker is required. Install Docker first: https://docs.docker.com/get-docker/"
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "[ERROR] Docker Compose v2 ('docker compose') is required."
  exit 1
fi

if [ -z "$AISEC_INSTALL_MODE" ]; then
  if [ -t 0 ]; then
    echo "Select installation mode:"
    echo "  1) Pre-built Docker Images (Recommended - zero source code on server)"
    echo "  2) Build from Dockerfile (Clones repository and builds locally)"
    read -r -p "Choose [1/2] (default 1): " choice
    case "${choice:-1}" in
      2) AISEC_INSTALL_MODE="dockerfile" ;;
      *) AISEC_INSTALL_MODE="image" ;;
    esac
  else
    AISEC_INSTALL_MODE="image"
  fi
fi

generate_b64() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$bytes" | tr '+/' '-_' | tr -d '\n'
  else
    head -c "$bytes" /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n'
  fi
}

env_value() {
  sed -n "s/^$2=//p" "$1" | tail -n 1 | tr -d "\r\"'"
}

set_env_value() {
  local env_file="$1" key="$2" value="$3" rest
  rest="$(grep -v "^${key}=" "$env_file" || true)"
  printf '%s\n%s=%s\n' "$rest" "$key" "$value" > "$env_file"
}

# Older installs have no admin token, and the proxy now refuses the published runner token.
upgrade_env() {
  local env_file="$1" runner_tok
  chmod 600 "$env_file"
  runner_tok="$(env_value "$env_file" AISEC_RUNNER_TOKEN)"
  case "$runner_tok" in
    ""|aisec_internal_runner_token_change_me|CHANGE_ME*)
      set_env_value "$env_file" AISEC_RUNNER_TOKEN "$(generate_b64 24)"
      echo "[WARN] Replaced the missing or default AISEC_RUNNER_TOKEN in $env_file."
      ;;
  esac
  case "$(env_value "$env_file" AISEC_ENCRYPTION_KEY)" in
    ""|CHANGE_ME*)
      set_env_value "$env_file" AISEC_ENCRYPTION_KEY "$(generate_b64 32)"
      echo "[WARN] AISEC_ENCRYPTION_KEY was unset or the placeholder; one was generated. Credentials saved by the old fallback encryption must be re-entered."
      ;;
  esac
  if [ -z "$(env_value "$env_file" AISEC_ADMIN_TOKEN)" ]; then
    if [ "$AISEC_ALLOW_UNAUTHENTICATED" = "true" ]; then
      set_env_value "$env_file" AISEC_ALLOW_UNAUTHENTICATED true
    elif [ "$(env_value "$env_file" AISEC_ALLOW_UNAUTHENTICATED)" != "true" ]; then
      NEW_ADMIN_TOKEN="$(generate_b64 32 | tr -d '=')"
      set_env_value "$env_file" AISEC_ADMIN_TOKEN "$NEW_ADMIN_TOKEN"
      echo "[WARN] This install had no AISEC_ADMIN_TOKEN. One was generated; the dashboard now asks for it."
    fi
  fi
}

write_env_if_missing() {
  local env_file="$1/.env"
  if [ -f "$env_file" ]; then
    echo "[INFO] Keeping existing $env_file"
    upgrade_env "$env_file"
    return
  fi
  if [ "$AISEC_ALLOW_UNAUTHENTICATED" != "true" ]; then
    NEW_ADMIN_TOKEN="$(generate_b64 32 | tr -d '=')"
  fi
  local enc_key runner_tok pg_pass zap_key
  enc_key="$(generate_b64 32)"
  runner_tok="$(generate_b64 24)"
  pg_pass="$(generate_b64 18)"
  zap_key="$(generate_b64 16)"

  # Secrets file: owner-only from the moment it is created.
  (umask 077 && cat > "$env_file") <<EOF
POSTGRES_USER=aisec
POSTGRES_PASSWORD=${pg_pass}
POSTGRES_DB=aisec
DATABASE_URL=postgresql+asyncpg://aisec:${pg_pass}@postgres:5432/aisec
REDIS_URL=redis://redis:6379/0

AISEC_ENCRYPTION_KEY=${enc_key}
AISEC_ADMIN_TOKEN=${NEW_ADMIN_TOKEN}
AISEC_ALLOW_UNAUTHENTICATED=${AISEC_ALLOW_UNAUTHENTICATED}
AISEC_ENABLE_WEB_TERMINAL=false
AISEC_RUNNER_TOKEN=${runner_tok}
AISEC_EPHEMERAL_TTL_SECONDS=1800

AISEC_ALLOW_PRIVATE_TARGETS=true
AISEC_MAX_CPU_PERCENT=90
AISEC_GPU_MODE=auto
AISEC_MAX_K6_VUS=2000
AISEC_MAX_K6_DURATION_SECONDS=600
AISEC_MAX_SQLMAP_RISK=1
AISEC_MAX_SQLMAP_LEVEL=1

ZAP_API_URL=http://zap:17480
ZAP_API_KEY=${zap_key}
RUNNER_MODE=remote
RUNNER_SERVICE_URL=http://runners:17490
PROXY_CONTROL_URL=http://proxy:17489

AI_DEFAULT_BASE_URL=http://host.docker.internal:11434/v1
AI_DEFAULT_API_KEY=
AI_DEFAULT_MODEL=llama3.1

AISEC_WEB_PORT=17400
AISEC_API_PORT=17410
AISEC_PROXY_PORT=17488
INTERNAL_API_URL=http://backend:17410
NEXT_PUBLIC_API_URL=http://localhost:17410
NEXT_PUBLIC_WS_URL=ws://localhost:17410
CORS_ORIGINS=http://localhost:17400,http://127.0.0.1:17400
EOF
  chmod 600 "$env_file"
  echo "[INFO] Generated $env_file with fresh secrets."
}

mkdir -p "$AISEC_DIR"
cd "$AISEC_DIR"

HOST_CORES="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
CPU_CAP="$(awk -v c="$HOST_CORES" 'BEGIN { v = c * 0.90; if (v < 0.5) v = 0.5; printf "%.2f", v }')"
cat > "$AISEC_DIR/docker-compose.limits.yml" <<EOF
services:
  zap:
    cpus: ${CPU_CAP}
  runners:
    cpus: ${CPU_CAP}
  backend:
    cpus: ${CPU_CAP}
  worker:
    cpus: ${CPU_CAP}
EOF
echo "[INFO] Configured 90% host CPU guardrail: ${CPU_CAP} cores max per heavy service (host=${HOST_CORES} cores)."

COMPOSE_FILES=(-f "$AISEC_DIR/docker-compose.yml" -f "$AISEC_DIR/docker-compose.limits.yml")
if [ -d /dev/dri ] && ls /dev/dri/renderD* >/dev/null 2>&1; then
  if [ "$AISEC_INSTALL_MODE" != "dockerfile" ]; then
    curl -fsSL "$AISEC_RAW_BASE/docker-compose.gpu.yml" -o "$AISEC_DIR/docker-compose.gpu.yml" || true
  fi
  if [ -f "$AISEC_DIR/docker-compose.gpu.yml" ]; then
    COMPOSE_FILES+=(-f "$AISEC_DIR/docker-compose.gpu.yml")
    echo "[INFO] Detected DRI GPU device (/dev/dri/renderD*); enabling GPU acceleration overlay."
  fi
fi

if [ "$AISEC_INSTALL_MODE" = "dockerfile" ]; then
  echo "[INFO] Installing via Dockerfile build in $AISEC_DIR..."
  if ! command -v git >/dev/null 2>&1; then
    echo "[ERROR] git is required for dockerfile mode."
    exit 1
  fi
  if [ ! -d "$AISEC_DIR/.git" ]; then
    if [ -n "$(ls -A "$AISEC_DIR" 2>/dev/null)" ]; then
      git -C "$AISEC_DIR" init -b main
      git -C "$AISEC_DIR" remote add origin "$AISEC_REPO_URL"
      git -C "$AISEC_DIR" fetch --depth 1 origin main
      git -C "$AISEC_DIR" checkout -f -B main origin/main
    else
      git clone --depth 1 "$AISEC_REPO_URL" "$AISEC_DIR"
    fi
  else
    git -C "$AISEC_DIR" pull --ff-only
  fi
  write_env_if_missing "$AISEC_DIR"
  docker compose "${COMPOSE_FILES[@]}" up --build -d
else
  echo "[INFO] Installing via Pre-built Docker Images (no source code) in $AISEC_DIR..."
  curl -fsSL "$AISEC_RAW_BASE/docker-compose.dist.yml" -o "$AISEC_DIR/docker-compose.yml"
  write_env_if_missing "$AISEC_DIR"
  docker compose "${COMPOSE_FILES[@]}" pull
  docker compose "${COMPOSE_FILES[@]}" up -d
fi

echo ""
echo "aisec is running!"
echo "  Web UI:     http://localhost:17400"
echo "  API:        http://localhost:17410"
echo "  Live Proxy: 127.0.0.1:17488"
echo "  Install dir: $AISEC_DIR"
echo ""
if [ -n "$NEW_ADMIN_TOKEN" ]; then
  echo "  SAVE THIS admin token (shown once; also stored in $AISEC_DIR/.env):"
  echo ""
  echo "      $NEW_ADMIN_TOKEN"
  echo ""
  echo "  The dashboard asks for it on first visit."
elif [ -z "$(env_value "$AISEC_DIR/.env" AISEC_ADMIN_TOKEN)" ]; then
  echo "  [WARN] Running WITHOUT authentication (AISEC_ALLOW_UNAUTHENTICATED=true)."
  echo "  Anyone who can reach ports 17400/17410 can control this scanner."
else
  echo "  Admin token: unchanged (AISEC_ADMIN_TOKEN in $AISEC_DIR/.env)."
fi
