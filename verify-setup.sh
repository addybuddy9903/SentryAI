#!/usr/bin/env bash
# ============================================
# SentraAI - Post-Setup Verification Script (Linux/macOS)
# Run after setup to verify all components are working correctly.
# ============================================

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_status() { echo -e "${CYAN}[$(date '+%H:%M:%S')] $*${NC}"; }
log_pass() { echo -e "${GREEN}✅ PASS: $*${NC}"; ((PASSED++)); }
log_fail() { echo -e "${RED}❌ FAIL: $*${NC}"; ((FAILED++)); }
log_warn() { echo -e "${YELLOW}⚠️  WARN: $*${NC}"; ((WARNINGS++)); }

PASSED=0
FAILED=0
WARNINGS=0

PROJECT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_PATH"

echo -e "${CYAN}"
cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║           SentraAI - Post-Setup Verification                 ║
╚══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

# -----------------------------------------------------------------------------
# 1. DOCKER CONTAINERS
# -----------------------------------------------------------------------------
log_status "1. Checking Docker containers..."

EXPECTED=(
    "sentryai-postgres"
    "sentryai-redis"
    "sentryai-neo4j"
    "sentryai-n8n"
    "sentryai-n8n-worker"
    "sentryai-caddy-local"
    "sentryai-n8n-mcp"
)

for container in "${EXPECTED[@]}"; do
    status=$(docker inspect --format='{{.State.Health.Status}}' "$container" 2>/dev/null || docker inspect --format='{{.State.Status}}' "$container" 2>/dev/null || echo "missing")
    if [[ "$status" == "healthy" ]] || [[ "$status" == "running" ]]; then
        log_pass "$container is $status"
    else
        log_fail "$container is $status (expected healthy/running)"
    fi
done

# -----------------------------------------------------------------------------
# 2. SERVICE ENDPOINTS
# -----------------------------------------------------------------------------
log_status "2. Checking service endpoints..."

# n8n health
if curl -k -s -f --max-time 10 "https://sentryai.local/healthz" | grep -q "OK"; then
    log_pass "n8n health endpoint returns OK"
else
    log_fail "n8n health check failed"
fi

# n8n UI
if curl -k -s -f --max-time 10 "https://sentryai.local/" >/dev/null; then
    log_pass "n8n UI accessible"
else
    log_fail "n8n UI not accessible"
fi

# Neo4j
if [[ -f ".env" ]]; then
    NEO4J_PASS=$(grep '^NEO4J_PASSWORD=' .env | cut -d'=' -f2)
    if [[ -n "$NEO4J_PASS" ]]; then
        AUTH_B64=$(echo -n "neo4j:$NEO4J_PASS" | base64)
        if curl -s -f --max-time 10 \
            -H "Authorization: Basic $AUTH_B64" \
            -H "Content-Type: application/json" \
            -d '{"statements":[{"statement":"RETURN 1"}]}' \
            "http://localhost:7474/db/neo4j/tx/commit" >/dev/null; then
            log_pass "Neo4j HTTP endpoint responds"
        else
            log_fail "Neo4j HTTP endpoint failed"
        fi
    fi
fi

# -----------------------------------------------------------------------------
# 3. NEO4J SCHEMA
# -----------------------------------------------------------------------------
log_status "3. Verifying Neo4j schema..."

if [[ -n "${NEO4J_PASS:-}" ]]; then
    AUTH_B64=$(echo -n "neo4j:$NEO4J_PASS" | base64)

    # Constraints
    CONSTRAINTS=$(curl -s -f --max-time 10 \
        -H "Authorization: Basic $AUTH_B64" \
        -H "Content-Type: application/json" \
        -d '{"statements":[{"statement":"SHOW CONSTRAINTS"}]}' \
        "http://localhost:7474/db/neo4j/tx/commit" 2>/dev/null | \
        python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d['results'][0]['data'])) if d['results'][0]['data'] else print(0)" 2>/dev/null || echo "0")

    if [[ "$CONSTRAINTS" -ge 7 ]]; then
        log_pass "Neo4j has $CONSTRAINTS constraints (expected 7+)"
    else
        log_warn "Neo4j has only $CONSTRAINTS constraints"
    fi

    # Sample alerts
    ALERT_COUNT=$(curl -s -f --max-time 10 \
        -H "Authorization: Basic $AUTH_B64" \
        -H "Content-Type: application/json" \
        -d '{"statements":[{"statement":"MATCH (a:Alert) RETURN count(a)"}]}' \
        "http://localhost:7474/db/neo4j/tx/commit" 2>/dev/null | \
        python3 -c "import sys,json; d=json.load(sys.stdin); print(d['results'][0]['data'][0]['row'][0]) if d['results'][0]['data'] else print(0)" 2>/dev/null || echo "0")

    if [[ "$ALERT_COUNT" -ge 20 ]]; then
        log_pass "Neo4j has $ALERT_COUNT sample alerts (expected 22)"
    else
        log_warn "Neo4j has only $ALERT_COUNT alerts"
    fi
fi

# -----------------------------------------------------------------------------
# 4. N8N API & WORKFLOW
# -----------------------------------------------------------------------------
log_status "4. Checking n8n API and workflow..."

if [[ -f ".env" ]]; then
    API_KEY=$(grep '^N8N_API_KEY=' .env | cut -d'=' -f2)
    if [[ -n "$API_KEY" ]]; then
        WORKFLOWS=$(curl -k -s -f --max-time 10 \
            -H "X-N8N-API-KEY: $API_KEY" \
            "https://sentryai.local/api/v1/workflows" 2>/dev/null || echo '{"data":[]}')

        COUNT=$(echo "$WORKFLOWS" | python3 -c "import sys,json; print(len(json.load(sys.stdin)['data']))" 2>/dev/null || echo "0")
        log_pass "n8n API accessible ($COUNT workflows total)"

        # Check for SentraAI workflow
        HAS_WF=$(echo "$WORKFLOWS" | python3 -c "
import sys,json
d=json.load(sys.stdin)
for w in d['data']:
    if 'SentraAI' in w.get('name','') or 'SOC' in w.get('name',''):
        print('found')
        break
else:
    print('missing')
" 2>/dev/null || echo "missing")

        if [[ "$HAS_WF" == "found" ]]; then
            log_pass "SentraAI workflow found in n8n"
        else
            log_warn "SentraAI workflow NOT found - needs import"
        fi
    else
        log_warn "N8N_API_KEY not in .env - skipping API checks"
    fi
fi

# -----------------------------------------------------------------------------
# 5. WORKFLOW FILE
# -----------------------------------------------------------------------------
log_status "5. Verifying workflow file..."

WF_FILE="workflows/sentraai-soc-processing.json"
if [[ -f "$WF_FILE" ]]; then
    NODE_COUNT=$(python3 -c "import json; print(len(json.load(open('$WF_FILE'))['nodes']))" 2>/dev/null || echo "0")
    if [[ "$NODE_COUNT" -ge 20 ]]; then
        log_pass "Workflow file has $NODE_COUNT nodes (expected 24)"
    else
        log_fail "Workflow file has only $NODE_COUNT nodes"
    fi

    KEY_NODES=("Webhook" "Extract IOCs" "AI Investigation Agent" "Respond to Webhook - Success" "Respond to Webhook - Error" "Error Handler")
    for node in "${KEY_NODES[@]}"; do
        FOUND=$(python3 -c "
import json
d=json.load(open('$WF_FILE'))
for n in d['nodes']:
    if n.get('name') == '$node':
        print('found')
        break
else:
    print('missing')
" 2>/dev/null || echo "missing")

        if [[ "$FOUND" == "found" ]]; then
            log_pass "Workflow has '$node' node"
        else
            log_fail "Workflow MISSING '$node' node"
        fi
    done
else
    log_fail "Workflow file not found at $WF_FILE"
fi

# -----------------------------------------------------------------------------
# SUMMARY
# -----------------------------------------------------------------------------
echo -e "${CYAN}"
cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║                      VERIFICATION SUMMARY                    ║
╚══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

echo -e "${GREEN}✅ Passed: $PASSED${NC}"
echo -e "${YELLOW}⚠️  Warnings: $WARNINGS${NC}"
echo -e "${RED}❌ Failed: $FAILED${NC}"

if [[ $FAILED -eq 0 ]]; then
    echo -e "\n${GREEN}🎉 ALL CHECKS PASSED! SentraAI is ready to use.${NC}"
    echo -e "${CYAN}Next: Open https://sentryai.local and complete n8n setup${NC}"
    exit 0
else
    echo -e "\n${RED}❌ Some checks failed. Review output above.${NC}"
    echo -e "${YELLOW}Check docker logs: docker compose -f docker-compose.yml -f docker-compose.local.yml logs <service>${NC}"
    exit 1
fi