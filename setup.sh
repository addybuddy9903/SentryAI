#!/usr/bin/env bash
# ============================================
# SentraAI - Automated Setup Script for Linux/macOS
# Run with: bash setup.sh
# ============================================

set -euo pipefail

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
GRAY='\033[0;90m'
NC='\033[0m' # No Color

# Helpers
log_status() { echo -e "${CYAN}[$(date '+%H:%M:%S')] $*${NC}"; }
log_success() { echo -e "${GREEN}✅ $*${NC}"; }
log_error() { echo -e "${RED}❌ $*${NC}"; }
log_warning() { echo -e "${YELLOW}⚠️  $*${NC}"; }
log_info() { echo -e "${GRAY}ℹ️  $*${NC}"; }

# Check if running as root (for /etc/hosts)
check_sudo() {
    if [[ $EUID -ne 0 ]]; then
        log_warning "Not running as root. Will use sudo for /etc/hosts modification."
        SUDO="sudo"
    else
        SUDO=""
    fi
}

# Generate random secret
gen_secret() {
    local bytes=${1:-32}
    local encoding=${2:-base64}
    if [[ "$encoding" == "hex" ]]; then
        openssl rand -hex $bytes
    else
        openssl rand -base64 $bytes
    fi
}

# Test if port is free
test_port() {
    local port=$1
    if command -v nc >/dev/null; then
        ! nc -z localhost $port 2>/dev/null
    elif command -v ss >/dev/null; then
        ! ss -ltn | grep -q ":$port "
    else
        # Fallback: try to bind with python
        python3 -c "import socket; s=socket.socket(); s.bind(('', $port)); s.close()" 2>/dev/null
    fi
}

# ============================================
# MAIN
# ============================================

echo -e "${CYAN}"
cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║           SentraAI - Automated Setup for Linux/macOS         ║
║         SOC Alert Processing System Deployment               ║
╚══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

PROJECT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_PATH"
log_status "Working directory: $PROJECT_PATH"

# -----------------------------------------------------------------------------
# STEP 1: Verify Project Files
# -----------------------------------------------------------------------------
log_status "Step 1: Verifying project structure..."

REQUIRED_FILES=(
    "docker-compose.yml"
    "docker-compose.local.yml"
    "Caddyfile"
    "Caddyfile.local"
    ".env.example"
    "neo4j/init.cypher"
    "workflows/sentraai-soc-processing.json"
    "sentryai.local.pem"
    "sentryai.local-key.pem"
)

MISSING=()
for file in "${REQUIRED_FILES[@]}"; do
    if [[ ! -f "$file" ]]; then
        MISSING+=("$file")
    fi
done

if [[ ${#MISSING[@]} -gt 0 ]]; then
    log_error "Missing required files:"
    for f in "${MISSING[@]}"; do echo "  - $f"; done
    exit 1
fi
log_success "All required files present"

# -----------------------------------------------------------------------------
# STEP 2: Check Prerequisites
# -----------------------------------------------------------------------------
log_status "Step 2: Checking prerequisites..."

# Docker
if ! command -v docker >/dev/null; then
    log_error "Docker not found. Install from docker.com"
    exit 1
fi
DOCKER_VER=$(docker --version)
log_info "Docker: $DOCKER_VER"

# Docker Compose v2
if ! docker compose version >/dev/null 2>&1; then
    log_error "Docker Compose v2 not found. Update Docker."
    exit 1
fi
COMPOSE_VER=$(docker compose version)
log_info "Docker Compose: $COMPOSE_VER"

# Check ports
PORTS=(80 443 5678 7474 7687 3000)
BUSY_PORTS=()
for port in "${PORTS[@]}"; do
    if ! test_port $port; then
        BUSY_PORTS+=($port)
    fi
done

if [[ ${#BUSY_PORTS[@]} -gt 0 ]]; then
    log_warning "Ports in use (may conflict): ${BUSY_PORTS[*]}"
    read -p "Continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
else
    log_success "All required ports available"
fi

# -----------------------------------------------------------------------------
# STEP 3: Generate Secrets & Create .env
# -----------------------------------------------------------------------------
log_status "Step 3: Generating secrets and creating .env..."

declare -A SECRETS
SECRETS[N8N_ENCRYPTION_KEY]=$(gen_secret 32 base64)
SECRETS[N8N_API_KEY]=$(gen_secret 32 hex)
SECRETS[POSTGRES_PASSWORD]=$(gen_secret 24 base64)
SECRETS[REDIS_PASSWORD]=$(gen_secret 24 base64)
SECRETS[NEO4J_PASSWORD]=$(gen_secret 16 base64)

# Save secrets to file
SECRETS_FILE="$PROJECT_PATH/generated-secrets.txt"
cat > "$SECRETS_FILE" << EOF
# SentraAI Generated Secrets - $(date)
# KEEP THIS FILE SECURE - NEEDED FOR DISASTER RECOVERY
# ============================================
N8N_ENCRYPTION_KEY=${SECRETS[N8N_ENCRYPTION_KEY]}
N8N_API_KEY=${SECRETS[N8N_API_KEY]}
POSTGRES_PASSWORD=${SECRETS[POSTGRES_PASSWORD]}
REDIS_PASSWORD=${SECRETS[REDIS_PASSWORD]}
NEO4J_PASSWORD=${SECRETS[NEO4J_PASSWORD]}
EOF
chmod 600 "$SECRETS_FILE"
log_warning "Secrets saved to: $SECRETS_FILE (KEEP SECURE!)"

# Create .env
ENV_FILE="$PROJECT_PATH/.env"
if [[ -f "$ENV_FILE" ]]; then
    log_warning ".env already exists. Backing up to .env.backup"
    cp "$ENV_FILE" "$ENV_FILE.backup"
fi

cat > "$ENV_FILE" << EOF
# ============================================
# SentraAI - Environment Configuration
# Generated: $(date)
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
N8N_ENCRYPTION_KEY=${SECRETS[N8N_ENCRYPTION_KEY]}
N8N_API_KEY=${SECRETS[N8N_API_KEY]}

# -----------------------------------------------------------------------------
# POSTGRESQL
# -----------------------------------------------------------------------------
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=${SECRETS[POSTGRES_PASSWORD]}

# -----------------------------------------------------------------------------
# REDIS
# -----------------------------------------------------------------------------
REDIS_PASSWORD=${SECRETS[REDIS_PASSWORD]}

# -----------------------------------------------------------------------------
# NEO4J
# -----------------------------------------------------------------------------
NEO4J_PASSWORD=${SECRETS[NEO4J_PASSWORD]}
NEO4J_AUTH=neo4j/\${NEO4J_PASSWORD}

# -----------------------------------------------------------------------------
# EXTERNAL API KEYS (Add your keys here)
# -----------------------------------------------------------------------------
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OPENAI_API_KEY=
SLACK_WEBHOOK_URL=
SIEM_WEBHOOK_SECRET=
EOF
log_success ".env created with generated secrets"

# -----------------------------------------------------------------------------
# STEP 4: Update /etc/hosts
# -----------------------------------------------------------------------------
log_status "Step 4: Updating /etc/hosts..."

check_sudo

HOSTS_FILE="/etc/hosts"
ENTRIES=(
    "127.0.0.1 sentryai.local"
    "127.0.0.1 neo4j.local"
)

CHANGED=false
for entry in "${ENTRIES[@]}"; do
    if ! grep -q "$entry" "$HOSTS_FILE"; then
        echo "$entry" | $SUDO tee -a "$HOSTS_FILE" >/dev/null
        log_info "Added: $entry"
        CHANGED=true
    fi
done

if [[ "$CHANGED" == true ]]; then
    log_success "/etc/hosts updated"
else
    log_info "/etc/hosts already configured"
fi

# -----------------------------------------------------------------------------
# STEP 5: Deploy Docker Stack
# -----------------------------------------------------------------------------
log_status "Step 5: Deploying Docker stack (local mode)..."

COMPOSE_CMD="docker compose -f docker-compose.yml -f docker-compose.local.yml"
log_info "Running: $COMPOSE_CMD up -d"
$COMPOSE_CMD up -d

log_success "Docker stack started"

# -----------------------------------------------------------------------------
# STEP 6: Wait for Services & Health Checks
# -----------------------------------------------------------------------------
log_status "Step 6: Waiting for services to become healthy..."

declare -A SERVICE_TIMEOUTS=(
    ["sentryai-postgres"]=60
    ["sentryai-redis"]=30
    ["sentryai-neo4j"]=120
    ["sentryai-n8n"]=90
    ["sentryai-n8n-worker"]=60
    ["sentryai-caddy-local"]=30
    ["sentryai-n8n-mcp"]=60
)

for container in "${!SERVICE_TIMEOUTS[@]}"; do
    timeout=${SERVICE_TIMEOUTS[$container]}
    log_info "Waiting for $container (timeout: ${timeout}s)..."

    start_time=$(date +%s)
    while true; do
        if docker ps --filter "name=$container" --filter "status=running" --format "{{.Names}}" | grep -q "$container"; then
            log_success "$container is running"
            break
        fi

        elapsed=$(($(date +%s) - start_time))
        if [[ $elapsed -ge $timeout ]]; then
            log_warning "$container not ready after ${timeout}s"
            docker logs "$container" --tail 20
            break
        fi

        sleep 2
        echo -n "."
    done
    echo
done

# -----------------------------------------------------------------------------
# STEP 7: Verify Endpoints
# -----------------------------------------------------------------------------
log_status "Step 7: Verifying service endpoints..."

# n8n health
if curl -k -s -f --max-time 10 "https://sentryai.local/healthz" | grep -q "OK"; then
    log_success "n8n health check: OK"
else
    log_warning "n8n health check failed (may still be starting)"
fi

# Neo4j
NEO4J_AUTH="neo4j:${SECRETS[NEO4J_PASSWORD]}"
NEO4J_AUTH_B64=$(echo -n "$NEO4J_AUTH" | base64)
if curl -s -f --max-time 10 \
    -H "Authorization: Basic $NEO4J_AUTH_B64" \
    -H "Content-Type: application/json" \
    -d '{"statements":[{"statement":"RETURN 1"}]}' \
    "http://localhost:7474/db/neo4j/tx/commit" >/dev/null; then
    log_success "Neo4j HTTP endpoint: OK"
else
    log_warning "Neo4j check failed (may still be starting)"
fi

# -----------------------------------------------------------------------------
# STEP 8: Summary
# -----------------------------------------------------------------------------
echo -e "${GREEN}"
cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║                    SETUP COMPLETE! 🎉                        ║
╚══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

echo -e "${CYAN}📋 NEXT STEPS (Manual in n8n UI):${NC}"
echo -e "  ${YELLOW}1.${NC} Open browser: https://sentryai.local"
echo -e "  ${YELLOW}2.${NC} Login: admin@sentryai.local / admin123"
echo -e "  ${RED}3.${NC} CHANGE DEFAULT PASSWORD immediately!"
echo -e "  ${YELLOW}4.${NC} Import workflow: Workflows → Import → workflows/sentraai-soc-processing.json"
echo -e "  ${YELLOW}5.${NC} Configure 6 credentials in Settings → Credentials:"
echo -e "     ${GRAY}- OpenAI API (your key)${NC}"
echo -e "     ${GRAY}- VirusTotal API (header: x-apikey)${NC}"
echo -e "     ${GRAY}- AbuseIPDB API (header: Key)${NC}"
echo -e "     ${GRAY}- Neo4j Basic Auth (neo4j / ${SECRETS[NEO4J_PASSWORD]})${NC}"
echo -e "     ${GRAY}- Slack Webhook (if using)${NC}"
echo -e "     ${GRAY}- SIEM API (if using)${NC}"
echo -e "  ${YELLOW}6.${NC} Map credentials to workflow nodes"
echo -e "  ${YELLOW}7.${NC} Activate workflow (toggle Active)"
echo -e "  ${YELLOW}8.${NC} Test: cd scripts && python test-attacks.py --all"

echo -e "\n${CYAN}🔐 SAVED SECRETS (keep secure!):${NC}"
echo -e "  ${YELLOW}File:${NC} $SECRETS_FILE"
for key in "${!SECRETS[@]}"; do
    echo -e "  ${GRAY}$key=${SECRETS[$key]}${NC}"
done

echo -e "\n${CYAN}📚 Full documentation: CLAUDE-SETUP.md${NC}"
echo -e "${CYAN}📊 Dashboard: Open dashboard.html in browser${NC}"