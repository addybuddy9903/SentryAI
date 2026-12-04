# SentraAI - Step-by-Step Setup Guide

## Prerequisites

### System Requirements
- **OS**: Windows 10/11, macOS, or Linux
- **Docker**: Docker Desktop 4.0+ or Docker Engine 20.10+
- **Docker Compose**: v2.0+ (included with Docker Desktop)
- **Memory**: 4 GB RAM minimum (8 GB recommended)
- **Disk**: 10 GB free space
- **Network**: Internet access for pulling images and API calls

### Required Accounts & API Keys
| Service | Purpose | Free Tier |
|---------|---------|-----------|
| VirusTotal | File/URL/IP reputation | 4 req/min |
| AbuseIPDB | IP abuse confidence | 1000 req/day |
| OpenAI | GPT-5-mini for AI investigation | Pay-per-use |
| Slack | High-risk notifications | Free workspace |

---

## Installation Steps

### 1. Clone Repository
```bash
git clone <your-repository-url> SentryAI
cd SentryAI
```

### 2. Generate Secrets
Run these commands to generate secure random values:

```bash
# Linux/macOS/Git Bash
N8N_ENCRYPTION_KEY=$(openssl rand -base64 32)
N8N_API_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -base64 24)
REDIS_PASSWORD=$(openssl rand -base64 24)
NEO4J_PASSWORD=$(openssl rand -base64 16)

echo "N8N_ENCRYPTION_KEY=$N8N_ENCRYPTION_KEY"
echo "N8N_API_KEY=$N8N_API_KEY"
echo "POSTGRES_PASSWORD=$POSTGRES_PASSWORD"
echo "REDIS_PASSWORD=$REDIS_PASSWORD"
echo "NEO4J_PASSWORD=$NEO4J_PASSWORD"
```

```powershell
# Windows PowerShell
$N8N_ENCRYPTION_KEY = [Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Max 256 }))
$N8N_API_KEY = -join (1..32 | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) })
$POSTGRES_PASSWORD = [Convert]::ToBase64String((1..24 | ForEach-Object { Get-Random -Max 256 }))
$REDIS_PASSWORD = [Convert]::ToBase64String((1..24 | ForEach-Object { Get-Random -Max 256 }))
$NEO4J_PASSWORD = [Convert]::ToBase64String((1..16 | ForEach-Object { Get-Random -Max 256 }))

Write-Host "N8N_ENCRYPTION_KEY=$N8N_ENCRYPTION_KEY"
Write-Host "N8N_API_KEY=$N8N_API_KEY"
Write-Host "POSTGRES_PASSWORD=$POSTGRES_PASSWORD"
Write-Host "REDIS_PASSWORD=$REDIS_PASSWORD"
Write-Host "NEO4J_PASSWORD=$NEO4J_PASSWORD"
```

**⚠️ SAVE THESE VALUES** - especially `N8N_ENCRYPTION_KEY` (required for disaster recovery).

### 3. Create Environment File
```bash
cp .env.example .env
```

Edit `.env` with your values:
```bash
# Domain (use sentryai.local for local dev)
N8N_HOST=sentryai.local
ACME_EMAIL=your@email.com
GENERIC_TIMEZONE=UTC

# n8n Security (from step 2)
N8N_ENCRYPTION_KEY=your_generated_key
N8N_API_KEY=your_generated_key

# Database
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=your_generated_password

# Redis
REDIS_PASSWORD=your_generated_password

# Neo4j
NEO4J_PASSWORD=your_generated_password
NEO4J_AUTH=neo4j/your_generated_password

# API Keys (get from respective services)
VIRUSTOTAL_API_KEY=your_vt_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
OPENAI_API_KEY=your_openai_key
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
```

### 4. Configure Local DNS (Development Only)
Add to `/etc/hosts` (Linux/mac) or `C:\Windows\System32\drivers\etc\hosts` (Windows):
```
127.0.0.1 sentryai.local
```

### 5. Deploy Stack

#### Local Development (Self-Signed Certs)
```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```

#### Production (Let's Encrypt HTTPS)
```bash
# Ensure N8N_HOST is a real domain with DNS A record pointing to server
docker compose up -d
```

### 6. Verify Deployment
```bash
# Check all containers running
docker compose ps

# Check logs
docker compose logs -f n8n

# Health check
curl -k https://sentryai.local/healthz
# Should return: {"status":"ok"}
```

---

## n8n Configuration

### 1. Initial Setup
1. Open https://sentryai.local (accept cert warning for local)
2. Complete setup wizard:
   - Email: `admin@sentryai.local`
   - Password: `admin123` (change after first login)
   - Name: Admin User

### 2. Import Workflows
1. Go to **Workflows** → **Import**
2. Select `workflows/sentraai-soc-processing.json` → Import
3. Select `workflows/sentraai-dashboard-api.json` → Import

### 3. Configure Credentials
Go to **Settings** → **Credentials** → **New Credential** for each:

| Credential Type | Name | Configuration |
|----------------|------|---------------|
| **VirusTotal API** | `virustotalApi` | API Key from https://www.virustotal.com/gui/my-apikey |
| **AbuseIPDB API** | `abuseipdbApi` | API Key from https://www.abuseipdb.com/api.html |
| **HTTP Basic Auth** | `neo4jAuth` | User: `neo4j`, Password: from `.env` NEO4J_PASSWORD |
| **OpenAI API** | `openAiApi` | API Key from https://platform.openai.com/api-keys |
| **HTTP Header Auth** | `slackWebhook` | Header: `Authorization`, Value: `Bearer YOUR_SLACK_WEBHOOK_URL` |
| **HTTP Header Auth** | `siemApi` | Header: `Authorization`, Value: `Bearer YOUR_SIEM_TOKEN` |

**Note**: Credential names must match exactly (case-sensitive).

### 4. Configure AI Agent Node
Open `SentraAI SOC Alert Processing` workflow:
1. Click **AI Investigation Agent** node
2. Verify sub-nodes connected:
   - **Model**: OpenAI Chat Model → Credential: `openAiApi`
   - **Memory**: Simple Memory → Session ID: `fromInput`
   - **Output Parser**: Structured Output Parser → Schema: (pre-configured)
   - **Tools**: 3 HTTP Request Tools (VT, AbuseIPDB, Neo4j)

### 5. Activate Workflows
1. Open each workflow
2. Click **Activate** (top-right toggle)
3. Verify status shows "Active"

---

## Neo4j Verification

### Access Neo4j Browser
```bash
# Port forward if needed
# Local: http://localhost:7474
# Production: https://yourdomain.com:7474 (via Caddy)

# Login
# Username: neo4j
# Password: from .env NEO4J_PASSWORD
```

### Verify Pre-loaded Data
Run in Neo4j Browser:
```cypher
// Check attack campaigns
MATCH (c:Campaign) RETURN c.name, c.threat_actor, c.start_date

// Check alerts
MATCH (a:Alert) RETURN count(a) as total_alerts

// Check MITRE techniques
MATCH (m:MITRE) RETURN count(m) as total_techniques

// Sample correlation query
MATCH (a:Alert)-[:HAS_IOC]->(ioc)<-[:HAS_IOC]-(a2:Alert)
WHERE a <> a2
RETURN a.id, a2.id, ioc.value
LIMIT 10
```

Expected: 5 campaigns, 22 alerts, 25 MITRE techniques.

---

## Testing the System

### 1. Dashboard Test
```bash
# Open dashboard.html in browser
# Click "Simulate Attacks" tab
# Click "🔐 SSH Brute Force" button
# Verify report appears in "Reports" tab
```

### 2. CLI Test
```bash
cd scripts
python test-attacks.py --attacks ssh-brute phishing
```

### 3. n8n Execution Test
1. Go to n8n **Executions** tab
2. Click latest execution
3. Verify all nodes executed (green checkmarks)
4. Click **Respond to Webhook - Success** → View output JSON

### 4. Correlation Graph Test
1. Dashboard → **Correlation Graph** tab
2. Select **🌳 Hierarchical** → Click **Load Correlation Graph**
3. Click alert node → View investigation modal

---

## Troubleshooting

### n8n Not Starting
```bash
# Check logs
docker compose logs n8n

# Common issues:
# - Port 5678 already in use
# - PostgreSQL not ready (wait for healthcheck)
# - N8N_ENCRYPTION_KEY not set
```

### Workflow Validation Errors
1. Open workflow in n8n
2. Click **Validate** (top menu)
3. Fix each error:
   - Missing credentials → Configure in Settings → Credentials
   - Expression syntax → Check `{{$json.field}}` format
   - Node connections → Verify all required connections exist

### AI Agent Returns Invalid JSON
- Verify Structured Output Parser schema matches exactly
- Enable `autoFix: true` in Output Parser options
- Check OpenAI API key has credits and model access

### Neo4j Connection Refused
- Use internal hostname: `neo4j:7474` (not `localhost`)
- Verify Neo4j container healthy: `docker compose ps`
- Check credentials: `neo4jAuth` basic auth

### Dashboard Shows No Data
- Run attack simulations first
- Click "Refresh Stats" in dashboard
- Check browser console (F12) for API errors
- Verify dashboard API workflow is active

### Slack Notifications Not Sending
- Verify webhook URL format: `https://hooks.slack.com/services/XXX/YYY/ZZZ`
- Test with curl:
```bash
curl -X POST -H 'Content-type: application/json' \
  --data '{"text":"Test from SentraAI"}' \
  YOUR_SLACK_WEBHOOK_URL
```
- Check n8n execution logs for Slack node error

---

## Maintenance

### Backup
```bash
# Backup n8n data (includes workflows, credentials, executions)
docker compose exec postgres pg_dump -U n8n n8n > backup_n8n_$(date +%Y%m%d).sql

# Backup Neo4j
docker compose exec neo4j neo4j-admin database dump neo4j --to-path=/backups

# Backup volumes
docker run --rm -v sentryai_n8n_data:/data -v $(pwd):/backup alpine tar czf /backup/n8n_data_$(date +%Y%m%d).tar.gz -C /data .
```

### Update
```bash
# Pull latest images
docker compose pull

# Restart with new images
docker compose up -d

# Verify
docker compose ps
```

### Reset (Development Only)
```bash
# Stop and remove all data
docker compose down -v

# Restart fresh
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```

---

## Production Hardening Checklist

- [ ] Change default n8n admin password
- [ ] Use strong, unique passwords for all services
- [ ] Enable 2FA on n8n (Settings → Users)
- [ ] Restrict Caddy to specific domains
- [ ] Configure firewall: only 80, 443 exposed
- [ ] Set up log aggregation (Loki, ELK, etc.)
- [ ] Configure monitoring (Prometheus + Grafana)
- [ ] Schedule regular backups
- [ ] Document disaster recovery procedure
- [ ] Test restore from backup quarterly