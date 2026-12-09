# SentraAI - Setup Instructions for Claude Code

**This file is designed to be read by another Claude Code instance to automatically set up the SentraAI SOC Alert Processing System on a new machine.**

---

## 📋 Project Overview

SentraAI is an automated Security Operations Center (SOC) alert processing system built on n8n. It:
- Ingests Wazuh security alerts via webhook
- Enriches them with threat intelligence (VirusTotal, AbuseIPDB, Neo4j)
- Performs AI-powered investigation using OpenAI GPT-5-mini
- Delivers structured investigation reports with automated Slack notifications

**Stack**: n8n (Queue Mode) + PostgreSQL + Redis + Neo4j + Caddy (HTTPS) + OpenAI

---

## 🎯 Your Mission

Set up the complete SentraAI stack on this machine. Follow these steps **in order**. Do not skip steps. Report status after each major step.

---

## 📁 Step 1: Verify Project Structure

First, confirm all required files exist in the project root:

```bash
ls -la
```

**Required files** (must exist):
- `docker-compose.yml` - Main Docker Compose stack
- `docker-compose.local.yml` - Local development override (with self-signed certs)
- `Caddyfile` - Production Caddy config
- `Caddyfile.local` - Local Caddy config (uses pre-generated certs)
- `.env.example` - Environment template
- `neo4j/init.cypher` - Neo4j schema initialization
- `workflows/sentraai-soc-processing.json` - n8n workflow export
- `sentryai.local.pem` / `sentryai.local-key.pem` - Local TLS certs (for localhost HTTPS)

**If any files are missing**, the project was not copied correctly. Stop and report.

---

## 🔧 Step 2: Check Prerequisites

Run these commands to verify the environment:

```bash
# Check Docker
docker --version
docker compose version

# Check OS
uname -a  # Linux/Mac
# OR
ver       # Windows

# Check available ports (80, 443, 5678, 7474, 7687, 3000)
# Should be free
```

**Requirements**:
- Docker 24+ and Docker Compose v2+
- 4GB+ RAM available
- Ports 80, 443, 5678, 7474, 7687, 3000 available
- Windows: Run in PowerShell as Administrator (for hosts file edit)
- Linux/Mac: sudo access

---

## 🔐 Step 3: Generate Secrets & Create .env

**CRITICAL**: You must generate unique secrets for this deployment. Run these commands:

```bash
# Generate all secrets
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

**SAVE THESE VALUES** - especially `N8N_ENCRYPTION_KEY` (needed for disaster recovery).

Now create `.env` from `.env.example`:

```bash
cp .env.example .env
```

Edit `.env` and fill in **ALL** values:

```env
# ============================================
# DOMAIN & NETWORK (LOCAL DEVELOPMENT)
# ============================================
N8N_HOST=sentryai.local
ACME_EMAIL=admin@local.dev          # Not used for local (self-signed certs)
GENERIC_TIMEZONE=America/New_York   # Or your timezone

# ============================================
# n8n SECURITY (USE GENERATED VALUES ABOVE)
# ============================================
N8N_ENCRYPTION_KEY=<paste-generated-value>
N8N_API_KEY=<paste-generated-value>

# ============================================
# POSTGRESQL
# ============================================
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=<paste-generated-value>

# ============================================
# REDIS
# ============================================
REDIS_PASSWORD=<paste-generated-value>

# ============================================
# NEO4J
# ============================================
NEO4J_PASSWORD=<paste-generated-value>
NEO4J_AUTH=neo4j/${NEO4J_PASSWORD}

# ============================================
# EXTERNAL API KEYS (Get from providers, or leave empty for now)
# ============================================
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OPENAI_API_KEY=
SLACK_WEBHOOK_URL=
SIEM_WEBHOOK_SECRET=
```

**For local development**, you can leave API keys empty initially - they're configured in n8n UI later.

---

## 🌐 Step 4: Configure Local DNS (Windows Only)

**Windows**: Add to `C:\Windows\System32\drivers\etc\hosts` (run PowerShell as Admin):

```powershell
Add-Content -Path "C:\Windows\System32\drivers\etc\hosts" -Value "`n127.0.0.1 sentryai.local neo4j.local`n"
```

**Linux/Mac**: Add to `/etc/hosts` (sudo):

```bash
echo "127.0.0.1 sentryai.local neo4j.local" | sudo tee -a /etc/hosts
```

Verify:
```bash
ping sentryai.local
# Should resolve to 127.0.0.1
```

---

## 🐳 Step 5: Deploy the Stack

Use the **local override** for development (uses self-signed certs, no Let's Encrypt):

```bash
# Start all services
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d

# Watch logs
docker compose -f docker-compose.yml -f docker-compose.local.yml logs -f
```

Wait for all services to be healthy (check with `docker compose ps`).

**Expected healthy services**:
- `sentryai-postgres` (healthy)
- `sentryai-redis` (healthy)
- `sentryai-neo4j` (healthy - may take 60s first run)
- `sentryai-n8n` (healthy)
- `sentryai-n8n-worker` (healthy)
- `sentryai-caddy-local` (healthy)
- `sentryai-n8n-mcp` (healthy - depends on n8n)

---

## ✅ Step 6: Verify Services

Run these health checks:

```bash
# n8n health
curl -k https://sentryai.local/healthz
# Should return: OK

# Neo4j health (may take a minute)
curl -u neo4j:<NEO4J_PASSWORD> http://localhost:7474/db/neo4j/tx/commit \
  -H "Content-Type: application/json" \
  -d '{"statements":[{"statement":"RETURN 1"}]}'

# Caddy
curl -k https://sentryai.local

# n8n API (should require auth)
curl -k https://sentryai.local/api/v1/workflows \
  -H "X-N8N-API-KEY: <N8N_API_KEY>"
```

---

## 🔧 Step 7: Initialize Neo4j Schema

The schema is auto-loaded via APOC on container startup. Verify it loaded:

```bash
# Check constraints
curl -u neo4j:<NEO4J_PASSWORD> http://localhost:7474/db/neo4j/tx/commit \
  -H "Content-Type: application/json" \
  -d '{"statements":[{"statement":"SHOW CONSTRAINTS"}]}'

# Check sample data
curl -u neo4j:<NEO4J_PASSWORD> http://localhost:7474/db/neo4j/tx/commit \
  -H "Content-Type: application/json" \
  -d '{"statements":[{"statement":"MATCH (a:Alert) RETURN count(a) as alert_count"}]}'
```

Should show 22 alerts, 14 tactics, 25 techniques, 5 threat actors, etc.

---

## 🌐 Step 8: Access n8n UI & Complete Setup

Open browser: **https://sentryai.local**

**First-time setup wizard**:
1. **Owner account**: Use credentials from docker-compose.yml:
   - Email: `admin@sentryai.local`
   - Password: `admin123`
   - Name: `Admin User`
2. **Skip** telemetry/questions
3. You'll land on the workflows page

**Important**: Change the default password immediately after first login!

---

## 📥 Step 9: Import Workflow

In n8n UI:

1. Click **Workflows** → **Import** (top right)
2. Select `workflows/sentraai-soc-processing.json`
3. Click **Import**
4. Workflow "SentraAI SOC Alert Processing" appears

**Verify import**: Open workflow, check all 24 nodes are present.

---

## 🔑 Step 10: Configure Credentials in n8n

Go to **Settings** (gear icon) → **Credentials** → **New Credential** for each:

| Credential Type | Name | Configuration |
|----------------|------|---------------|
| **OpenAI API** | `OpenAI account` | API Key: `<your-openai-key>` |
| **HTTP Header Auth** | `VirusTotal API` | Header: `x-apikey`, Value: `<vt-key>` |
| **HTTP Header Auth** | `AbuseIPDB API` | Header: `Key`, Value: `<abuseipdb-key>` |
| **HTTP Basic Auth** | `Neo4j Auth` | User: `neo4j`, Password: `<NEO4J_PASSWORD>` |
| **HTTP Header Auth** | `Slack Webhook` | Header: `Authorization`, Value: `Bearer <slack-webhook-url>` |
| **HTTP Header Auth** | `SIEM API` | Header: `Authorization`, Value: `Bearer <siem-key>` |

**For local testing without API keys**: Create dummy credentials with placeholder values, but note that VirusTotal/AbuseIPDB/Slack nodes will fail (they have `continueErrorOutput` so workflow continues).

---

## 🔗 Step 11: Map Credentials to Workflow Nodes

Open the workflow, click each node and assign credentials:

| Node | Credential to Assign |
|------|---------------------|
| OpenAI Chat Model | `OpenAI account` |
| VirusTotal Enrichment | `VirusTotal API` |
| AbuseIPDB Enrichment | `AbuseIPDB API` |
| Neo4j Correlation | `Neo4j Auth` |
| AI Investigation Agent tools (3) | Auto-use above via credential types |
| Slack - High Risk Alert | `Slack Webhook` |
| Store Report | `SIEM API` |

**How**: Click node → Credentials dropdown → Select credential → Save.

---

## ⚙️ Step 12: Configure Workflow Settings

In workflow editor:
1. Click **Workflow Settings** (wrench icon)
2. **Error Workflow**: Create a new workflow named "SentraAI Error Handler" with:
   - Error Trigger node
   - Slack notification node
   - Respond to Webhook (500)
3. Assign this as the Error Workflow
4. **Save** workflow

---

## ✅ Step 13: Activate Workflow

1. Toggle **Active** switch (top right) → **Activate**
2. Workflow is now listening at: `https://sentryai.local/webhook/wazuh/alert`

---

## 🧪 Step 14: Test the Workflow

Run the test script:

```bash
cd scripts
python test-attacks.py --url https://sentryai.local/webhook/wazuh/alert --all --delay 3
```

Or use the batch file on Windows:
```cmd
scripts\run-demo.bat
```

**Expected results**:
- 8 attacks sent
- Each returns 200 with `report_id` and `risk_level`
- Check n8n **Executions** tab for details
- Open `dashboard.html` in browser to visualize results

---

## 🔍 Step 15: Verify End-to-End

Check these in n8n Executions:
1. **Webhook** received payload
2. **Extract IOCs** found IPs/domains/hashes
3. **VirusTotal/AbuseIPDB/Neo4j** enrichment ran (check for errors if no API keys)
4. **AI Investigation Agent** produced structured JSON output
5. **Risk routing** worked (High/Critical → Slack, Low/Medium → Store)
6. **Store Report** → **Respond to Webhook (200)**

---

## 📊 Step 16: Open Dashboard

Open `dashboard.html` in browser (double-click or serve):

```bash
# Quick serve
cd ..
python -m http.server 8080
# Open http://localhost:8080/dashboard.html
```

Dashboard shows:
- Attack graph with alerts, IOCs, MITRE techniques
- Risk levels color-coded
- Correlation edges between related alerts

---

## 🎯 Step 17: Production Checklist (Optional)

If deploying to production server with real domain:

1. **Update `.env`**:
   - `N8N_HOST=yourdomain.com`
   - `ACME_EMAIL=your@email.com`
   - Fill in all API keys

2. **Use production compose** (no local override):
   ```bash
   docker compose -f docker-compose.yml up -d
   ```

3. **DNS**: Point `yourdomain.com` A record to server IP

4. **Caddy** auto-provisions Let's Encrypt certs

5. **Firewall**: Open 80, 443 only (Caddy handles rest internally)

---

## 🐛 Troubleshooting

| Issue | Solution |
|-------|----------|
| `docker compose` fails | Check Docker daemon running, ports free |
| Neo4j unhealthy | Wait 60s, check `docker logs sentryai-neo4j` |
| n8n not accessible | Check Caddy logs, verify hosts file, certs |
| Workflow validation errors | Open workflow, check each node for red errors |
| AI Agent returns invalid JSON | Verify Structured Output Parser schema matches exactly |
| Slack not sending | Check webhook URL, execution logs for HTTP error |
| MCP won't connect | Ensure n8n running, API key set, same Docker network |

---

## 📝 Key Files Reference

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Production stack (Caddy + n8n queue mode + DBs) |
| `docker-compose.local.yml` | Local override (self-signed certs, localhost) |
| `Caddyfile.local` | Local HTTPS with mkcert certs |
| `.env` | All secrets (gitignored) |
| `neo4j/init.cypher` | Graph schema + 5 attack scenarios |
| `workflows/sentraai-soc-processing.json` | 24-node n8n workflow |
| `scripts/test-attacks.py` | Test payloads matching dashboard |
| `dashboard.html` | Interactive attack visualization |

---

## 🎉 Success Criteria

Setup is complete when:
- [ ] All 7 containers healthy
- [ ] n8n UI loads at https://sentryai.local
- [ ] Workflow imported and active
- [ ] All 6 credential types configured
- [ ] Test attacks return 200 with report_id
- [ ] Dashboard shows attack graph
- [ ] No errors in n8n executions

---

## 📞 Need Help?

Refer to:
- `CLAUDE.md` - Full project documentation
- `SENTRAAI_WORKFLOW_FIXES.md` - Workflow node specifications
- `docs/setup-guide.md` - Detailed deployment guide
- `docs/architecture.md` - System architecture
- n8n execution logs for debugging

---

**Generated for SentraAI project transfer. This file should be copied to the friend's machine along with the entire project directory.**