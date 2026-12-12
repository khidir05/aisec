# aisec Self-Hosted Installer (Windows PowerShell)
param(
    [ValidateSet("image", "dockerfile")]
    [string]$Mode = "image",
    [string]$InstallDir = "$HOME\aisec",
    [string]$RepoUrl = "https://github.com/khidir05/aisec.git",
    [string]$RawBase = "https://raw.githubusercontent.com/khidir05/aisec/main"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is required. Install Docker Desktop first."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Set-Location $InstallDir

function New-Secret([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return [Convert]::ToBase64String($buf).Replace('+', '-').Replace('/', '_')
}

if (-not (Test-Path "$InstallDir\.env")) {
    $encKey = New-Secret 32
    $runnerTok = New-Secret 24
    $pgPass = New-Secret 18
    $zapKey = New-Secret 16
    @"
POSTGRES_USER=aisec
POSTGRES_PASSWORD=$pgPass
POSTGRES_DB=aisec
DATABASE_URL=postgresql+asyncpg://aisec:$pgPass@postgres:5432/aisec
REDIS_URL=redis://redis:6379/0
AISEC_ENCRYPTION_KEY=$encKey
AISEC_ADMIN_TOKEN=
AISEC_RUNNER_TOKEN=$runnerTok
AISEC_EPHEMERAL_TTL_SECONDS=1800
AISEC_ALLOW_PRIVATE_TARGETS=true
AISEC_MAX_CPU_PERCENT=90
AISEC_GPU_MODE=auto
AISEC_MAX_K6_VUS=2000
AISEC_MAX_K6_DURATION_SECONDS=600
AISEC_MAX_SQLMAP_RISK=1
AISEC_MAX_SQLMAP_LEVEL=1
ZAP_API_URL=http://zap:17480
ZAP_API_KEY=$zapKey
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
"@ | Set-Content -Path "$InstallDir\.env" -Encoding UTF8
}

if ($Mode -eq "dockerfile") {
    if (-not (Test-Path "$InstallDir\.git")) {
        git clone --depth 1 $RepoUrl $InstallDir
    }
    docker compose up --build -d
} else {
    Invoke-WebRequest -Uri "$RawBase/docker-compose.dist.yml" -OutFile "$InstallDir\docker-compose.yml"
    docker compose pull
    docker compose up -d
}

Write-Host "aisec is running at http://localhost:17400"
