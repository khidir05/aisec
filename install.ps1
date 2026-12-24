# aisec Self-Hosted Installer (Windows PowerShell)
# Set $env:AISEC_ALLOW_UNAUTHENTICATED = "true" to run an OPEN dashboard without an admin token.
param(
    [ValidateSet("image", "dockerfile")]
    [string]$Mode = "image",
    [string]$InstallDir = "$HOME\aisec",
    [string]$RepoUrl = "https://github.com/khidir05/aisec.git",
    [string]$RawBase = "https://raw.githubusercontent.com/khidir05/aisec/main"
)

$ErrorActionPreference = "Stop"
$AllowOpen = $env:AISEC_ALLOW_UNAUTHENTICATED -eq "true"
$script:NewAdminToken = ""

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is required. Install Docker Desktop first."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$InstallDir = (Resolve-Path $InstallDir).Path
Set-Location $InstallDir
$EnvFile = Join-Path $InstallDir ".env"

function New-Secret([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return [Convert]::ToBase64String($buf).Replace('+', '-').Replace('/', '_')
}

# $ErrorActionPreference does not cover native commands.
function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

# UTF-8 without BOM, readable by the installing user only.
function Save-EnvFile([string[]]$Lines) {
    if (-not (Test-Path $EnvFile)) { New-Item -ItemType File -Path $EnvFile | Out-Null }
    if ($env:OS -eq "Windows_NT") {
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Invoke-Checked icacls @($EnvFile, "/inheritance:r", "/grant:r", "${user}:(F)") | Out-Null
    } else {
        Invoke-Checked chmod @("600", $EnvFile)
    }
    [System.IO.File]::WriteAllText($EnvFile, (($Lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}

function Get-EnvValue([string[]]$Lines, [string]$Key) {
    $line = $Lines | Where-Object { $_ -like "$Key=*" } | Select-Object -Last 1
    if ($line) { return $line.Substring($Key.Length + 1).Trim().Trim('"').Trim("'") }
    return ""
}

function Set-EnvValue([string[]]$Lines, [string]$Key, [string]$Value) {
    return @($Lines | Where-Object { $_ -notlike "$Key=*" }) + "$Key=$Value"
}

function Write-EnvIfMissing {
    if (Test-Path $EnvFile) {
        Write-Host "[INFO] Keeping existing $EnvFile"
        # ReadAllLines also strips the BOM written by earlier versions of this installer.
        $lines = [System.IO.File]::ReadAllLines($EnvFile)
        $runner = Get-EnvValue $lines "AISEC_RUNNER_TOKEN"
        if (-not $runner -or $runner -eq "aisec_internal_runner_token_change_me" -or $runner -like "CHANGE_ME*") {
            $lines = Set-EnvValue $lines "AISEC_RUNNER_TOKEN" (New-Secret 24)
            Write-Warning "Replaced the missing or default AISEC_RUNNER_TOKEN."
        }
        $encryption = Get-EnvValue $lines "AISEC_ENCRYPTION_KEY"
        if (-not $encryption -or $encryption -like "CHANGE_ME*") {
            $lines = Set-EnvValue $lines "AISEC_ENCRYPTION_KEY" (New-Secret 32)
            Write-Warning "AISEC_ENCRYPTION_KEY was unset or the placeholder; one was generated. Credentials saved by the old fallback encryption must be re-entered."
        }
        if (-not (Get-EnvValue $lines "AISEC_ADMIN_TOKEN")) {
            if ($AllowOpen) {
                $lines = Set-EnvValue $lines "AISEC_ALLOW_UNAUTHENTICATED" "true"
            } elseif ((Get-EnvValue $lines "AISEC_ALLOW_UNAUTHENTICATED") -ne "true") {
                $script:NewAdminToken = (New-Secret 32).TrimEnd('=')
                $lines = Set-EnvValue $lines "AISEC_ADMIN_TOKEN" $script:NewAdminToken
                Write-Warning "This install had no AISEC_ADMIN_TOKEN. One was generated; the dashboard now asks for it."
            }
        }
        Save-EnvFile $lines
        return
    }

    $encKey = New-Secret 32
    $runnerTok = New-Secret 24
    $pgPass = New-Secret 18
    $zapKey = New-Secret 16
    if (-not $AllowOpen) { $script:NewAdminToken = (New-Secret 32).TrimEnd('=') }
    $allow = if ($AllowOpen) { "true" } else { "false" }
    Save-EnvFile @(
        "POSTGRES_USER=aisec",
        "POSTGRES_PASSWORD=$pgPass",
        "POSTGRES_DB=aisec",
        "DATABASE_URL=postgresql+asyncpg://aisec:$pgPass@postgres:5432/aisec",
        "REDIS_URL=redis://redis:6379/0",
        "AISEC_ENCRYPTION_KEY=$encKey",
        "AISEC_ADMIN_TOKEN=$($script:NewAdminToken)",
        "AISEC_ALLOW_UNAUTHENTICATED=$allow",
        "AISEC_ENABLE_WEB_TERMINAL=false",
        "AISEC_RUNNER_TOKEN=$runnerTok",
        "AISEC_EPHEMERAL_TTL_SECONDS=1800",
        "AISEC_ALLOW_PRIVATE_TARGETS=true",
        "AISEC_MAX_CPU_PERCENT=90",
        "AISEC_GPU_MODE=auto",
        "AISEC_MAX_K6_VUS=2000",
        "AISEC_MAX_K6_DURATION_SECONDS=600",
        "AISEC_MAX_SQLMAP_RISK=1",
        "AISEC_MAX_SQLMAP_LEVEL=1",
        "ZAP_API_URL=http://zap:17480",
        "ZAP_API_KEY=$zapKey",
        "RUNNER_MODE=remote",
        "RUNNER_SERVICE_URL=http://runners:17490",
        "PROXY_CONTROL_URL=http://proxy:17489",
        "AI_DEFAULT_BASE_URL=http://host.docker.internal:11434/v1",
        "AI_DEFAULT_API_KEY=",
        "AI_DEFAULT_MODEL=llama3.1",
        "AISEC_WEB_PORT=17400",
        "AISEC_API_PORT=17410",
        "AISEC_PROXY_PORT=17488",
        "INTERNAL_API_URL=http://backend:17410",
        "NEXT_PUBLIC_API_URL=http://localhost:17410",
        "NEXT_PUBLIC_WS_URL=ws://localhost:17410",
        "CORS_ORIGINS=http://localhost:17400,http://127.0.0.1:17400"
    )
    Write-Host "[INFO] Generated $EnvFile with fresh secrets."
}

if ($Mode -eq "dockerfile") {
    # Clone before writing .env: git refuses to clone into a non-empty directory.
    if (-not (Test-Path (Join-Path $InstallDir ".git"))) {
        if (Get-ChildItem -Force -Path $InstallDir) {
            Invoke-Checked git @("-C", $InstallDir, "init", "-b", "main")
            Invoke-Checked git @("-C", $InstallDir, "remote", "add", "origin", $RepoUrl)
            Invoke-Checked git @("-C", $InstallDir, "fetch", "--depth", "1", "origin", "main")
            Invoke-Checked git @("-C", $InstallDir, "checkout", "-f", "-B", "main", "origin/main")
        } else {
            Invoke-Checked git @("clone", "--depth", "1", $RepoUrl, $InstallDir)
        }
    } else {
        Invoke-Checked git @("-C", $InstallDir, "pull", "--ff-only")
    }
    Write-EnvIfMissing
    Invoke-Checked docker @("compose", "up", "--build", "-d")
} else {
    Invoke-WebRequest -UseBasicParsing -Uri "$RawBase/docker-compose.dist.yml" -OutFile (Join-Path $InstallDir "docker-compose.yml")
    Write-EnvIfMissing
    Invoke-Checked docker @("compose", "pull")
    Invoke-Checked docker @("compose", "up", "-d")
}

Write-Host "aisec is running at http://localhost:17400"
if ($script:NewAdminToken) {
    Write-Host ""
    Write-Host "  SAVE THIS admin token (shown once; also stored in $EnvFile):"
    Write-Host ""
    Write-Host "      $($script:NewAdminToken)"
    Write-Host ""
    Write-Host "  The dashboard asks for it on first visit."
} elseif (-not (Get-EnvValue ([System.IO.File]::ReadAllLines($EnvFile)) "AISEC_ADMIN_TOKEN")) {
    Write-Warning "Running WITHOUT authentication (AISEC_ALLOW_UNAUTHENTICATED=true). Anyone who can reach ports 17400/17410 can control this scanner."
} else {
    Write-Host "  Admin token: unchanged (AISEC_ADMIN_TOKEN in $EnvFile)."
}
