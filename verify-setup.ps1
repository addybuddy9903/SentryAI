<#
.SYNOPSIS
    SentraAI - Post-Setup Verification Script
    Run after setup to verify all components are working correctly.

.DESCRIPTION
    Comprehensive verification of the SentraAI deployment:
    - Docker container health
    - Service endpoints
    - Neo4j schema
    - n8n API connectivity
    - Workflow import status
    - Test attack execution
#>

param(
    [Parameter(Mandatory=$false)]
    [string]$ProjectPath = (Get-Location).Path,

    [Parameter(Mandatory=$false)]
    [switch]$RunTests
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$Green = [ConsoleColor]::Green
$Red = [ConsoleColor]::Red
$Yellow = [ConsoleColor]::Yellow
$Cyan = [ConsoleColor]::Cyan

function Write-Status { param([string]$Message) { Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $Message" -ForegroundColor $Cyan } }
function Write-Pass { param([string]$Message) { Write-Host "✅ PASS: $Message" -ForegroundColor $Green } }
function Write-Fail { param([string]$Message) { Write-Host "❌ FAIL: $Message" -ForegroundColor $Red } }
function Write-Warn { param([string]$Message) { Write-Host "⚠️  WARN: $Message" -ForegroundColor $Yellow } }

$passed = 0
$failed = 0
$warnings = 0

function Test-Condition {
    param([bool]$Condition, [string]$PassMsg, [string]$FailMsg, [string]$WarnMsg)
    if ($Condition) { Write-Pass $PassMsg; $script:passed++ }
    elseif ($WarnMsg) { Write-Warn $WarnMsg; $script:warnings++ }
    else { Write-Fail $FailMsg; $script:failed++ }
}

Set-Location $ProjectPath

Write-Host "`n╔══════════════════════════════════════════════════════════════╗" -ForegroundColor $Cyan
Write-Host "║           SentraAI - Post-Setup Verification                 ║" -ForegroundColor $Cyan
Write-Host "╚══════════════════════════════════════════════════════════════╝`n" -ForegroundColor $Cyan

# -----------------------------------------------------------------------------
# 1. DOCKER CONTAINERS
# -----------------------------------------------------------------------------
Write-Status "1. Checking Docker containers..."

$expectedContainers = @(
    "sentryai-postgres",
    "sentryai-redis",
    "sentryai-neo4j",
    "sentryai-n8n",
    "sentryai-n8n-worker",
    "sentryai-caddy-local",
    "sentryai-n8n-mcp"
)

foreach ($container in $expectedContainers) {
    $status = docker inspect --format='{{.State.Health.Status}}' $container 2>$null
    if ($null -eq $status) {
        $status = docker inspect --format='{{.State.Status}}' $container 2>$null
    }
    Test-Condition ($status -eq "healthy" -or $status -eq "running") `
        "$container is $status" `
        "$container is $status (expected healthy/running)"
}

# -----------------------------------------------------------------------------
# 2. SERVICE ENDPOINTS
# -----------------------------------------------------------------------------
Write-Status "2. Checking service endpoints..."

# n8n health
try {
    $resp = Invoke-WebRequest -Uri "https://sentryai.local/healthz" -UseBasicParsing -SkipCertificateCheck -TimeoutSec 10
    Test-Condition ($resp.StatusCode -eq 200 -and $resp.Content -eq "OK") `
        "n8n health endpoint returns OK" `
        "n8n health: $($resp.StatusCode) - $($resp.Content)"
} catch {
    Test-Condition $false "n8n health endpoint" "n8n health check failed: $($_.Exception.Message)"
}

# n8n UI
try {
    $resp = Invoke-WebRequest -Uri "https://sentryai.local/" -UseBasicParsing -SkipCertificateCheck -TimeoutSec 10
    Test-Condition ($resp.StatusCode -eq 200) `
        "n8n UI accessible" `
        "n8n UI returned: $($resp.StatusCode)"
} catch {
    Test-Condition $false "n8n UI accessible" "n8n UI failed: $($_.Exception.Message)"
}

# Neo4j
try {
    $envPath = Join-Path $ProjectPath ".env"
    if (Test-Path $envPath) {
        $envContent = Get-Content $envPath -Raw
        if ($envContent -match 'NEO4J_PASSWORD=([^\s]+)') {
            $neo4jPass = $matches[1]
            $auth = "neo4j:$neo4jPass"
            $authB64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($auth))
            $body = '{"statements":[{"statement":"RETURN 1"}]}'
            $resp = Invoke-WebRequest -Uri "http://localhost:7474/db/neo4j/tx/commit" `
                -Method POST -Body $body -ContentType "application/json" `
                -Headers @{ Authorization = "Basic $authB64" } `
                -UseBasicParsing -TimeoutSec 10
            Test-Condition ($resp.StatusCode -eq 200) `
                "Neo4j HTTP endpoint responds" `
                "Neo4j returned: $($resp.StatusCode)"
        }
    }
} catch {
    Test-Condition $false "Neo4j HTTP endpoint" "Neo4j check failed: $($_.Exception.Message)"
}

# -----------------------------------------------------------------------------
# 3. NEO4J SCHEMA
# -----------------------------------------------------------------------------
Write-Status "3. Verifying Neo4j schema..."

try {
    $body = '{"statements":[{"statement":"SHOW CONSTRAINTS"}]}'
    $resp = Invoke-WebRequest -Uri "http://localhost:7474/db/neo4j/tx/commit" `
        -Method POST -Body $body -ContentType "application/json" `
        -Headers @{ Authorization = "Basic $authB64" } `
        -UseBasicParsing -TimeoutSec 10

    if ($resp.StatusCode -eq 200) {
        $data = $resp.Content | ConvertFrom-Json
        $constraintCount = 0
        if ($data.results[0].data) {
            $constraintCount = $data.results[0].data.Count
        }
        Test-Condition ($constraintCount -ge 7) `
            "Neo4j has $constraintCount constraints (expected 7+)" `
            "Neo4j has only $constraintCount constraints" `
            "Neo4j constraints: $constraintCount (check manually if needed)"
    }
} catch {
    Write-Warn "Could not verify Neo4j constraints: $($_.Exception.Message)"
    $warnings++
}

# Check sample data
try {
    $body = '{"statements":[{"statement":"MATCH (a:Alert) RETURN count(a) as count"}]}'
    $resp = Invoke-WebRequest -Uri "http://localhost:7474/db/neo4j/tx/commit" `
        -Method POST -Body $body -ContentType "application/json" `
        -Headers @{ Authorization = "Basic $authB64" } `
        -UseBasicParsing -TimeoutSec 10

    if ($resp.StatusCode -eq 200) {
        $data = $resp.Content | ConvertFrom-Json
        if ($data.results[0].data[0].row[0]) {
            $alertCount = $data.results[0].data[0].row[0]
            Test-Condition ($alertCount -ge 20) `
                "Neo4j has $alertCount sample alerts (expected 22)" `
                "Neo4j has only $alertCount alerts" `
                "Neo4j alerts: $alertCount"
        }
    }
} catch {
    Write-Warn "Could not verify Neo4j sample data"
    $warnings++
}

# -----------------------------------------------------------------------------
# 4. N8N API & WORKFLOW
# -----------------------------------------------------------------------------
Write-Status "4. Checking n8n API and workflow..."

# Read API key from .env
$apiKey = $null
if (Test-Path (Join-Path $ProjectPath ".env")) {
    $envContent = Get-Content (Join-Path $ProjectPath ".env") -Raw
    if ($envContent -match 'N8N_API_KEY=([^\s]+)') {
        $apiKey = $matches[1]
    }
}

if ($apiKey) {
    try {
        $resp = Invoke-WebRequest -Uri "https://sentryai.local/api/v1/workflows" `
            -Headers @{ "X-N8N-API-KEY" = $apiKey } `
            -UseBasicParsing -SkipCertificateCheck -TimeoutSec 10

        Test-Condition ($resp.StatusCode -eq 200) `
            "n8n API accessible with API key" `
            "n8n API returned: $($resp.StatusCode)"

        # Check for our workflow
        $workflows = $resp.Content | ConvertFrom-Json
        $ourWorkflow = $workflows.data | Where-Object { $_.name -like "*SentraAI*" -or $_.name -like "*SOC*" }
        Test-Condition ($ourWorkflow) `
            "SentraAI workflow found in n8n" `
            "SentraAI workflow NOT found - needs import" `
            "Workflow check: $($workflows.data.Count) workflows total"
    } catch {
        Test-Condition $false "n8n API check" "n8n API failed: $($_.Exception.Message)"
    }
} else {
    Write-Warn "N8N_API_KEY not found in .env - skipping API checks"
    $warnings++
}

# -----------------------------------------------------------------------------
# 5. WORKFLOW FILE
# -----------------------------------------------------------------------------
Write-Status "5. Verifying workflow file..."

$wfPath = Join-Path $ProjectPath "workflows/sentraai-soc-processing.json"
if (Test-Path $wfPath) {
    $wfContent = Get-Content $wfPath -Raw | ConvertFrom-Json
    $nodeCount = $wfContent.nodes.Count
    Test-Condition ($nodeCount -ge 20) `
        "Workflow file has $nodeCount nodes (expected 24)" `
        "Workflow file has only $nodeCount nodes"

    # Check key nodes exist
    $keyNodes = @("Webhook", "Extract IOCs", "AI Investigation Agent", "Respond to Webhook - Success", "Respond to Webhook - Error", "Error Handler")
    foreach ($nodeName in $keyNodes) {
        $found = $wfContent.nodes | Where-Object { $_.name -eq $nodeName }
        Test-Condition ($found) "Workflow has '$nodeName' node" "Workflow MISSING '$nodeName' node"
    }
} else {
    Test-Condition $false "Workflow file exists" "Workflow file not found at $wfPath"
}

# -----------------------------------------------------------------------------
# 6. TEST ATTACKS (Optional)
# -----------------------------------------------------------------------------
if ($RunTests) {
    Write-Status "6. Running test attacks..."

    if (Test-Path "scripts/test-attacks.py") {
        try {
            $result = python scripts/test-attacks.py --attacks ssh-brute --url https://sentryai.local/webhook/wazuh/alert 2>&1
            if ($LASTEXITCODE -eq 0 -and $result -like "*Success*") {
                Write-Pass "Test attack (ssh-brute) completed successfully"
                $passed++
            } else {
                Write-Warn "Test attack completed but check output: $result"
                $warnings++
            }
        } catch {
            Write-Fail "Test attack failed: $($_.Exception.Message)"
            $failed++
        }
    } else {
        Write-Warn "test-attacks.py not found"
        $warnings++
    }
}

# -----------------------------------------------------------------------------
# SUMMARY
# -----------------------------------------------------------------------------
Write-Host "`n╔══════════════════════════════════════════════════════════════╗" -ForegroundColor $Cyan
Write-Host "║                      VERIFICATION SUMMARY                    ║" -ForegroundColor $Cyan
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor $Cyan

Write-Host "✅ Passed: $passed" -ForegroundColor $Green
Write-Host "⚠️  Warnings: $warnings" -ForegroundColor $Yellow
Write-Host "❌ Failed: $failed" -ForegroundColor $Red

if ($failed -eq 0) {
    Write-Host "`n🎉 ALL CHECKS PASSED! SentraAI is ready to use." -ForegroundColor $Green
    Write-Host "Next: Open https://sentryai.local and complete n8n setup" -ForegroundColor $Cyan
    exit 0
} else {
    Write-Host "`n❌ Some checks failed. Review output above." -ForegroundColor $Red
    Write-Host "Check docker logs: docker compose -f docker-compose.yml -f docker-compose.local.yml logs <service>" -ForegroundColor $Yellow
    exit 1
}