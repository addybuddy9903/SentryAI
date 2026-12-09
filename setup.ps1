<#
.SYNOPSIS
    SentraAI - Automated Setup Script for Windows
    Run this script in PowerShell as Administrator to set up the entire stack.

.DESCRIPTION
    This script automates the SentraAI deployment on Windows:
    1. Checks prerequisites (Docker, ports)
    2. Generates secure secrets
    3. Creates .env file
    4. Updates hosts file
    5. Deploys Docker stack
    6. Verifies services
    7. Runs health checks

.NOTES
    Run as Administrator (required for hosts file modification)
    Project must be in current directory or specify -ProjectPath

.EXAMPLE
    # Run from project directory as Admin
    .\setup.ps1

.EXAMPLE
    # Specify project path
    .\setup.ps1 -ProjectPath "C:\Projects\SentryAI"
#>

param(
    [Parameter(Mandatory=$false)]
    [string]$ProjectPath = (Get-Location).Path,

    [Parameter(Mandatory=$false)]
    [switch]$SkipHostsFile,

    [Parameter(Mandatory=$false)]
    [switch]$SkipDockerCheck,

    [Parameter(Mandatory=$false)]
    [switch]$ProductionMode
)

# ============================================
# CONFIGURATION
# ============================================
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# Colors for output
$Green = [ConsoleColor]::Green
$Red = [ConsoleColor]::Red
$Yellow = [ConsoleColor]::Yellow
$Cyan = [ConsoleColor]::Cyan
$Gray = [ConsoleColor]::Gray

function Write-Status { param([string]$Message) { Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $Message" -ForegroundColor $Cyan } }
function Write-Success { param([string]$Message) { Write-Host "✅ $Message" -ForegroundColor $Green } }
function Write-Error { param([string]$Message) { Write-Host "❌ $Message" -ForegroundColor $Red } }
function Write-Warning { param([string]$Message) { Write-Host "⚠️  $Message" -ForegroundColor $Yellow } }
function Write-Info { param([string]$Message) { Write-Host "ℹ️  $Message" -ForegroundColor $Gray } }

# ============================================
# HELPER FUNCTIONS
# ============================================
function Test-AdminRights {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Command { param([string]$Command) {
    try { & $Command 2>$null | Out-Null; return $true } catch { return $false }
}}

function Get-RandomSecret { param([int]$Bytes = 32, [string]$Encoding = "base64") {
    $bytes = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    if ($Encoding -eq "hex") { return ($bytes | ForEach-Object { $_.ToString("x2") }) -join "" }
    return [Convert]::ToBase64String($bytes)
}}

function Test-Port { param([int]$Port) {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::IPv6Any, $Port)
    try { $listener.Start(); $listener.Stop(); return $true } catch { return $false }
}}

# ============================================
# MAIN SETUP
# ============================================
Write-Host "`n╔══════════════════════════════════════════════════════════════╗" -ForegroundColor $Cyan
Write-Host "║           SentraAI - Automated Setup for Windows             ║" -ForegroundColor $Cyan
Write-Host "║         SOC Alert Processing System Deployment               ║" -ForegroundColor $Cyan
Write-Host "╚══════════════════════════════════════════════════════════════╝`n" -ForegroundColor $Cyan

# Check admin rights
if (-not (Test-AdminRights)) {
    Write-Error "This script must be run as Administrator (required for hosts file)"
    Write-Info "Right-click PowerShell → 'Run as Administrator'"
    exit 1
}

# Set project path
Set-Location $ProjectPath
Write-Status "Working directory: $ProjectPath"

# -----------------------------------------------------------------------------
# STEP 1: Verify Project Files
# -----------------------------------------------------------------------------
Write-Status "Step 1: Verifying project structure..."

$requiredFiles = @(
    "docker-compose.yml",
    "docker-compose.local.yml",
    "Caddyfile",
    "Caddyfile.local",
    ".env.example",
    "neo4j/init.cypher",
    "workflows/sentraai-soc-processing.json",
    "sentryai.local.pem",
    "sentryai.local-key.pem"
)

$missing = @()
foreach ($file in $requiredFiles) {
    if (-not (Test-Path $file)) { $missing += $file }
}

if ($missing.Count -gt 0) {
    Write-Error "Missing required files:"
    $missing | ForEach-Object { Write-Host "  - $_" }
    exit 1
}
Write-Success "All required files present"

# -----------------------------------------------------------------------------
# STEP 2: Check Prerequisites
# -----------------------------------------------------------------------------
if (-not $SkipDockerCheck) {
    Write-Status "Step 2: Checking prerequisites..."

    # Docker
    if (-not (Test-Command "docker --version")) {
        Write-Error "Docker not found. Install Docker Desktop from docker.com"
        exit 1
    }
    $dockerVer = docker --version
    Write-Info "Docker: $dockerVer"

    # Docker Compose
    if (-not (Test-Command "docker compose version")) {
        Write-Error "Docker Compose v2 not found. Update Docker Desktop."
        exit 1
    }
    $composeVer = docker compose version
    Write-Info "Docker Compose: $composeVer"

    # Check ports
    $ports = @(80, 443, 5678, 7474, 7687, 3000)
    $busyPorts = @()
    foreach ($port in $ports) {
        if (-not (Test-Port $port)) { $busyPorts += $port }
    }
    if ($busyPorts.Count -gt 0) {
        Write-Warning "Ports in use (may conflict): $($busyPorts -join ', ')"
        Write-Warning "Continue anyway? (y/N)"
        $choice = Read-Host
        if ($choice -notmatch '^y$') { exit 1 }
    } else {
        Write-Success "All required ports available"
    }
}

# -----------------------------------------------------------------------------
# STEP 3: Generate Secrets & Create .env
# -----------------------------------------------------------------------------
Write-Status "Step 3: Generating secrets and creating .env..."

$secrets = @{
    N8N_ENCRYPTION_KEY = Get-RandomSecret 32 "base64"
    N8N_API_KEY        = Get-RandomSecret 32 "hex"
    POSTGRES_PASSWORD  = Get-RandomSecret 24 "base64"
    REDIS_PASSWORD     = Get-RandomSecret 24 "base64"
    NEO4J_PASSWORD     = Get-RandomSecret 16 "base64"
}

# Save secrets to file for reference
$secretsPath = Join-Path $ProjectPath "generated-secrets.txt"
$secretsContent = @"
# SentraAI Generated Secrets - $(Get-Date)
# KEEP THIS FILE SECURE - NEEDED FOR DISASTER RECOVERY
# ============================================
N8N_ENCRYPTION_KEY=$($secrets.N8N_ENCRYPTION_KEY)
N8N_API_KEY=$($secrets.N8N_API_KEY)
POSTGRES_PASSWORD=$($secrets.POSTGRES_PASSWORD)
REDIS_PASSWORD=$($secrets.REDIS_PASSWORD)
NEO4J_PASSWORD=$($secrets.NEO4J_PASSWORD)
"@
$secretsContent | Set-Content $secretsPath -Encoding UTF8
Write-Warning "Secrets saved to: $secretsPath (KEEP SECURE!)"

# Create .env
$envPath = Join-Path $ProjectPath ".env"
if (Test-Path $envPath) {
    Write-Warning ".env already exists. Backing up to .env.backup"
    Copy-Item $envPath "$envPath.backup" -Force
}

$envContent = @"
# ============================================
# SentraAI - Environment Configuration
# Generated: $(Get-Date)
# ============================================

# -----------------------------------------------------------------------------
# DOMAIN & NETWORK (LOCAL DEVELOPMENT)
# -----------------------------------------------------------------------------
N8N_HOST=sentryai.local
ACME_EMAIL=admin@local.dev
GENERIC_TIMEZONE=America/New_York

# -----------------------------------------------------------------------------
# n8n SECURITY (GENERATED - DO NOT CHANGE)
# -----------------------------------------------------------------------------
N8N_ENCRYPTION_KEY=$($secrets.N8N_ENCRYPTION_KEY)
N8N_API_KEY=$($secrets.N8N_API_KEY)

# -----------------------------------------------------------------------------
# POSTGRESQL
# -----------------------------------------------------------------------------
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=$($secrets.POSTGRES_PASSWORD)

# -----------------------------------------------------------------------------
# REDIS
# -----------------------------------------------------------------------------
REDIS_PASSWORD=$($secrets.REDIS_PASSWORD)

# -----------------------------------------------------------------------------
# NEO4J
# -----------------------------------------------------------------------------
NEO4J_PASSWORD=$($secrets.NEO4J_PASSWORD)
NEO4J_AUTH=neo4j/$($secrets.NEO4J_PASSWORD)

# -----------------------------------------------------------------------------
# EXTERNAL API KEYS (Add your keys here)
# -----------------------------------------------------------------------------
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OPENAI_API_KEY=
SLACK_WEBHOOK_URL=
SIEM_WEBHOOK_SECRET=
"@
$envContent | Set-Content $envPath -Encoding UTF8
Write-Success ".env created with generated secrets"

# -----------------------------------------------------------------------------
# STEP 4: Update Hosts File
# -----------------------------------------------------------------------------
if (-not $SkipHostsFile) {
    Write-Status "Step 4: Updating hosts file..."

    $hostsPath = "C:\Windows\System32\drivers\etc\hosts"
    $entries = @(
        "127.0.0.1 sentryai.local",
        "127.0.0.1 neo4j.local"
    )

    $hostsContent = Get-Content $hostsPath -Raw
    $changed = $false

    foreach ($entry in $entries) {
        if ($hostsContent -notmatch [regex]::Escape($entry)) {
            Add-Content -Path $hostsPath -Value "`n$entry" -Encoding UTF8
            Write-Info "Added: $entry"
            $changed = $true
        }
    }

    if ($changed) {
        Write-Success "Hosts file updated"
        # Flush DNS cache
        ipconfig /flushdns | Out-Null
    } else {
        Write-Info "Hosts file already configured"
    }
}

# -----------------------------------------------------------------------------
# STEP 5: Deploy Docker Stack
# -----------------------------------------------------------------------------
Write-Status "Step 5: Deploying Docker stack..."

$composeFiles = @("docker-compose.yml")
if (-not $ProductionMode) {
    $composeFiles += "docker-compose.local.yml"
    Write-Info "Using LOCAL mode (self-signed certs, sentryai.local)"
} else {
    Write-Info "Using PRODUCTION mode (Let's Encrypt, requires domain)"
}

$composeArgs = @("compose")
foreach ($f in $composeFiles) { $composeArgs += "-f", $f }
$composeArgs += "up", "-d"

Write-Info "Running: docker $($composeArgs -join ' ')"
$exitCode = (Start-Process docker -ArgumentList $composeArgs -Wait -PassThru).ExitCode

if ($exitCode -ne 0) {
    Write-Error "Docker compose failed (exit code: $exitCode)"
    Write-Info "Check logs: docker compose -f docker-compose.yml -f docker-compose.local.yml logs"
    exit 1
}

Write-Success "Docker stack started"

# -----------------------------------------------------------------------------
# STEP 6: Wait for Services & Health Checks
# -----------------------------------------------------------------------------
Write-Status "Step 6: Waiting for services to become healthy..."

$services = @(
    @{ Name = "PostgreSQL"; Container = "sentryai-postgres"; Port = 5432 },
    @{ Name = "Redis"; Container = "sentryai-redis"; Port = 6379 },
    @{ Name = "Neo4j"; Container = "sentryai-neo4j"; Port = 7474; Timeout = 120 },
    @{ Name = "n8n"; Container = "sentryai-n8n"; Port = 5678; Timeout = 90 },
    @{ Name = "n8n Worker"; Container = "sentryai-n8n-worker"; Port = 0 },
    @{ Name = "Caddy"; Container = "sentryai-caddy-local"; Port = 443 },
    @{ Name = "n8n MCP"; Container = "sentryai-n8n-mcp"; Port = 3000; Timeout = 60 }
)

foreach ($svc in $services) {
    $timeout = if ($svc.Timeout) { $svc.Timeout } else { 60 }
    $start = Get-Date

    Write-Host -NoNewline "  Waiting for $($svc.Name)... "

    while ((Get-Date) - $start).TotalSeconds -lt $timeout {
        $container = docker ps --filter "name=$($svc.Container)" --filter "status=running" --format "{{.Names}}"
        if ($container) {
            if ($svc.Port -gt 0) {
                if (Test-Port $svc.Port) { Write-Host "✅" -ForegroundColor $Green; break }
            } else {
                Write-Host "✅" -ForegroundColor $Green; break
            }
        }
        Start-Sleep 2
        Write-Host -NoNewline "."
    }

    if ((Get-Date) - $start).TotalSeconds -ge $timeout {
        Write-Host "❌ TIMEOUT" -ForegroundColor $Red
        Write-Warning "$($svc.Name) not ready after ${timeout}s"
        docker logs $svc.Container --tail 20
    }
}

# -----------------------------------------------------------------------------
# STEP 7: Verify Endpoints
# -----------------------------------------------------------------------------
Write-Status "Step 7: Verifying service endpoints..."

# n8n health
try {
    $resp = Invoke-WebRequest -Uri "https://sentryai.local/healthz" -UseBasicParsing -SkipCertificateCheck -TimeoutSec 10
    if ($resp.StatusCode -eq 200 -and $resp.Content -eq "OK") {
        Write-Success "n8n health check: OK"
    } else {
        Write-Warning "n8n health check returned: $($resp.StatusCode) - $($resp.Content)"
    }
} catch {
    Write-Warning "n8n health check failed: $($_.Exception.Message)"
}

# Neo4j
try {
    $neo4jAuth = "neo4j:$($secrets.NEO4J_PASSWORD)"
    $body = '{"statements":[{"statement":"RETURN 1"}]}'
    $resp = Invoke-WebRequest -Uri "http://localhost:7474/db/neo4j/tx/commit" `
        -Method POST -Body $body -ContentType "application/json" `
        -Headers @{ Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($neo4jAuth)) } `
        -UseBasicParsing -TimeoutSec 10
    if ($resp.StatusCode -eq 200) {
        Write-Success "Neo4j HTTP endpoint: OK"
    } else {
        Write-Warning "Neo4j returned: $($resp.StatusCode)"
    }
} catch {
    Write-Warning "Neo4j check failed: $($_.Exception.Message)"
}

# -----------------------------------------------------------------------------
# STEP 8: Summary & Next Steps
# -----------------------------------------------------------------------------
Write-Host "`n╔══════════════════════════════════════════════════════════════╗" -ForegroundColor $Green
Write-Host "║                    SETUP COMPLETE! 🎉                        ║" -ForegroundColor $Green
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor $Green

Write-Host "`n📋 NEXT STEPS (Manual in n8n UI):" -ForegroundColor $Cyan
Write-Host "  1. Open browser: https://sentryai.local" -ForegroundColor $Yellow
Write-Host "  2. Login: admin@sentryai.local / admin123" -ForegroundColor $Yellow
Write-Host "  3. CHANGE DEFAULT PASSWORD immediately!" -ForegroundColor $Red
Write-Host "  4. Import workflow: Workflows → Import → workflows/sentraai-soc-processing.json" -ForegroundColor $Yellow
Write-Host "  5. Configure 6 credentials in Settings → Credentials:" -ForegroundColor $Yellow
Write-Host "     - OpenAI API (your key)" -ForegroundColor $Gray
Write-Host "     - VirusTotal API (header: x-apikey)" -ForegroundColor $Gray
Write-Host "     - AbuseIPDB API (header: Key)" -ForegroundColor $Gray
Write-Host "     - Neo4j Basic Auth (neo4j / $($secrets.NEO4J_PASSWORD))" -ForegroundColor $Gray
Write-Host "     - Slack Webhook (if using)" -ForegroundColor $Gray
Write-Host "     - SIEM API (if using)" -ForegroundColor $Gray
Write-Host "  6. Map credentials to workflow nodes" -ForegroundColor $Yellow
Write-Host "  7. Activate workflow (toggle Active)" -ForegroundColor $Yellow
Write-Host "  8. Test: cd scripts; python test-attacks.py --all" -ForegroundColor $Yellow

Write-Host "`n🔐 SAVED SECRETS (keep secure!):" -ForegroundColor $Cyan
Write-Host "  File: $secretsPath" -ForegroundColor $Yellow
$secrets.GetEnumerator() | ForEach-Object { Write-Host "  $($_.Key)=$($_.Value)" -ForegroundColor $Gray }

Write-Host "`n📚 Full documentation: CLAUDE-SETUP.md" -ForegroundColor $Cyan
Write-Host "📊 Dashboard: Open dashboard.html in browser" -ForegroundColor $Cyan

# Pause for reading
if ($Host.UI.RawUI.WindowTitle -notmatch "ISE") {
    Write-Host "`nPress any key to exit..."
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}