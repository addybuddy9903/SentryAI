# 🛡️ SentraAI - SOC Alert Processing System

**A complete, production-ready n8n workflow for automated security alert investigation and response.**

> **College Submission Project** - Working prototype demonstrating automated SOC alert processing with AI-powered investigation, threat intelligence enrichment, and Neo4j-style correlation graphs.

---

## 🎯 Project Overview

SentraAI automates the Security Operations Center (SOC) alert lifecycle:

```
Wazuh/SIEM → Webhook → Extract IOCs → Threat Intel (VT, AbuseIPDB) 
     → Neo4j Correlation → AI Investigation (GPT-5-mini) 
     → Risk-Based Routing → Reports + Slack Alerts → Storage
```

### Key Capabilities
- ✅ **Alert Ingestion**: Webhook endpoint for Wazuh/SIEM alerts
- ✅ **IOC Extraction**: Regex-based extraction of IPs, domains, hashes, URLs
- ✅ **Threat Intelligence**: VirusTotal, AbuseIPDB enrichment with retry logic
- ✅ **Graph Correlation**: Neo4j query for historical alert correlation via shared IOCs
- ✅ **AI Investigation**: GPT-5-mini agent with structured JSON output (MITRE mapping, risk scoring, findings)
- ✅ **Risk-Based Routing**: Automatic escalation for High/Critical alerts
- ✅ **Notifications**: Slack alerts for high-risk findings
- ✅ **Storage**: Persistent report storage with webhook acknowledgment
- ✅ **Error Handling**: Comprehensive retry, error capture, and error workflow
- ✅ **Live Dashboard**: Real-time visualization with Neo4j-style correlation graphs
- ✅ **Attack Simulation**: 8 realistic attack scenarios for demo/testing

---

## 🏗️ Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│   Wazuh     │────▶│   Webhook    │────▶│  Extract IOCs   │
│   / SIEM    │     │  (n8n Entry) │     │  (Code Node)    │
└─────────────┘     └──────────────┘     └────────┬────────┘
                                                   │
                    ┌──────────────┐     ┌────────▼────────┐
                    │  Neo4j DB    │◀───▶│  Neo4j Correl.  │
                    │  (Graph DB)  │     │  (HTTP Request) │
                    └──────────────┘     └────────┬────────┘
                                                   │
         ┌──────────────┐     ┌──────────────┐     ▼
         │ VirusTotal   │     │  AbuseIPDB   │  ┌──────────────┐
         │   (API)      │     │   (API)      │  │ Merge Threat │
         └──────┬───────┘     └──────┬───────┘  │    Intel     │
                │                    │          └──────┬───────┘
                └────────┬───────────┘                 │
                         ▼                             ▼
                  ┌──────────────────────────────────────────┐
                  │         AI INVESTIGATION AGENT           │
                  │  • OpenAI GPT-5-mini (Responses API)     │
                  │  • Simple Memory (sessionId, 50 window)  │
                  │  • Structured Output Parser (JSON)       │
                  │  • Tools: VT, AbuseIPDB, Neo4j Query     │
                  └────────────────────┬─────────────────────┘
                                       │
                    ┌──────────────────┼──────────────────┐
                    ▼                  ▼                  ▼
            ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
            │ Has IOCs?   │    │High/Critical│    │  Generate   │
            │   (IF)      │    │  Risk? (IF) │    │   Reports   │
            └──────┬──────┘    └──────┬──────┘    └──────┬──────┘
                   │                  │                  │
                   ▼                  ▼                  ▼
            ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
            │ No IOCs     │    │ Slack Alert │    │ Store Report│
            │  Report     │    │(High Risk)  │    │  (SIEM/DB)  │
            └─────────────┘    └─────────────┘    └──────┬──────┘
                                                          │
                            ┌─────────────────────────────┘
                            ▼
                   ┌─────────────────┐
                   │ Respond to      │
                   │ Webhook (200)   │
                   └─────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites
- Docker & Docker Compose
- Domain with DNS (for production HTTPS) or use local mode
- API Keys: VirusTotal, AbuseIPDB, OpenAI, Slack (optional)

### 1. Clone & Configure
```bash
git clone <your-repo> SentryAI
cd SentryAI
cp .env.example .env
# Edit .env with your secrets (see Configuration below)
```

### 2. Deploy Stack
```bash
# Production (with HTTPS via Caddy)
docker compose up -d

# Local development (with self-signed certs)
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```

### 3. Verify Services
```bash
docker compose ps
# All services should show "healthy" or "running"
curl -k https://localhost/healthz  # or your domain
```

### 4. Access n8n
- Open https://localhost (or your domain)
- Complete setup wizard (admin@sentryai.local / admin123)
- Import workflows:
  1. Workflows → Import → `workflows/sentraai-soc-processing.json`
  2. Workflows → Import → `workflows/sentraai-dashboard-api.json`

### 5. Configure Credentials in n8n
Settings → Credentials → Add:
| Credential Type | Name | Configuration |
|----------------|------|---------------|
| VirusTotal API | `virustotalApi` | API Key from vt.com |
| AbuseIPDB API | `abuseipdbApi` | API Key from abuseipdb.com |
| HTTP Basic Auth | `neo4jAuth` | User: `neo4j`, Pass: from .env |
| OpenAI API | `openAiApi` | API Key from platform.openai.com |
| Slack Webhook | `slackWebhook` | Webhook URL from Slack |
| HTTP Header Auth | `siemApi` | Bearer token for your SIEM |

### 6. Activate & Test
```bash
# In n8n UI: Activate both workflows
# Then run attack simulations:
python scripts/test-attacks.py --all
# Or open dashboard.html in browser
```

---

## ⚙️ Configuration

### Required Environment Variables (.env)
```bash
# n8n
N8N_HOST=yourdomain.com                    # Your domain
N8N_ENCRYPTION_KEY=<openssl rand -base64 32>  # CRITICAL - backup this!
N8N_API_KEY=<openssl rand -hex 32>         # For MCP/external access

# PostgreSQL
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=<secure-password>

# Redis
REDIS_PASSWORD=<secure-password>

# Neo4j
NEO4J_PASSWORD=<secure-password>
NEO4J_AUTH=neo4j/${NEO4J_PASSWORD}

# Caddy (Let's Encrypt)
ACME_EMAIL=your@email.com

# API Keys (also configure in n8n Credentials UI)
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OPENAI_API_KEY=
SLACK_WEBHOOK_URL=
```

### Generate Secrets
```bash
N8N_ENCRYPTION_KEY=$(openssl rand -base64 32)
N8N_API_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -base64 24)
REDIS_PASSWORD=$(openssl rand -base64 24)
NEO4J_PASSWORD=$(openssl rand -base64 16)
```

---

## 🎮 Attack Simulation

### Dashboard (Visual)
Open `dashboard.html` in browser → Click "Simulate Attacks" tab → Click any attack button

### CLI Script
```bash
# Run all attacks
python scripts/test-attacks.py --all

# Run specific attacks
python scripts/test-attacks.py --attacks ssh-brute phishing ransomware

# Interactive mode
python scripts/test-attacks.py -i

# List available attacks
python scripts/test-attacks.py --list

# Custom webhook URL
python scripts/test-attacks.py --url https://yourdomain.com/webhook/wazuh/alert --all
```

### Available Attacks
| Attack | MITRE | Risk | Description |
|--------|-------|------|-------------|
| `ssh-brute` | T1110 | High | 47 failed SSH logins from 203.0.113.45 |
| `malware-hash` | T1059 | Critical | Cobalt Strike beacon, HTTPS C2 |
| `phishing` | T1566 | High | Credential harvesting via fake payroll portal |
| `lateral-movement` | T1021 | Critical | PsExec from web-server to file-server |
| `data-exfil` | T1041 | Critical | 2.1GB exfil to bulletproof hosting |
| `ransomware` | T1486 | Critical | LockBit 3.0 via GPO deployment |
| `web-exploit` | T1190 | Critical | Log4Shell JNDI injection attempt |
| `no-iocs` | T1110.003 | Low | Internal service account (false positive) |

---

## 📊 Dashboard Features

Open `dashboard.html` in any browser (no server needed - uses localStorage):

### Tabs
1. **📋 Reports** - Investigation reports with findings, MITRE mapping, recommendations
2. **🎯 Simulate Attacks** - One-click attack simulation buttons
3. **🕸️ Correlation Graph** - Neo4j-style visualizations:
   - **Hierarchical**: Category → Time → Alert
   - **Correlation Network**: Shared IOCs between alerts
   - **Timeline**: Chronological alert flow
   - **MITRE Coverage**: Techniques used across alerts
4. **📊 Analytics** - Charts: Risk distribution, Attack types, Timeline, Top MITRE techniques

### Graph Interactions
- Click alert nodes → Full investigation report modal
- Double-click → Center on node
- Drag to pan, scroll to zoom
- Export graph as JSON

---

## 🔧 n8n Workflow Details

### Main Workflow: `sentraai-soc-processing.json`
**24 Nodes** organized in 4 groups:

| Group | Nodes |
|-------|-------|
| Ingestion & Enrichment | Webhook, Extract IOCs, Remove Duplicates, Normalize Fields, VirusTotal, AbuseIPDB, Neo4j Correlation, Merge Threat Intel |
| AI Investigation | AI Agent, OpenAI Model, Memory, Output Parser, VT Tool, AbuseIPDB Tool, Neo4j Tool |
| Risk Routing & Reporting | Has IOCs?, High/Critical Risk?, Report High/Critical, Report Low/Medium, Report No IOCs |
| Notification & Storage | Slack Alert, Store Report, Respond Success, Respond Error, Error Handler |

### Key Features
- **Structured Output**: JSON schema validated (autoFix enabled)
- **Error Handling**: All network nodes have retry (3x, 5s) + error output wiring
- **Memory**: Session-based (50 message window)
- **Tools**: 3 HTTP Request Tools for AI agent (VT, AbuseIPDB, Neo4j)
- **Webhook Response**: Manual mode with success/error response nodes

### Dashboard API Workflow: `sentraai-dashboard-api.json`
- GET `/webhook/dashboard/data` → Returns alerts, graph nodes/edges, stats
- Queries n8n executions for completed workflow runs
- Builds correlation graph from stored reports

---

## 🧪 Testing Checklist

### Pre-Deployment
- [ ] All `.env` values filled
- [ ] `docker compose config` validates
- [ ] Domain DNS resolves to server IP (production)

### Post-Deployment
- [ ] n8n UI loads at https://yourdomain.com
- [ ] Neo4j Browser at https://yourdomain.com:7474 (or port-forward)
- [ ] Both workflows import without errors
- [ ] All 6 credential types configured in n8n
- [ ] Workflow validation returns zero errors
- [ ] Test payload processes successfully
- [ ] Slack notification received for High/Critical
- [ ] Webhook returns 200 with report_id
- [ ] Dashboard loads correlation graph
- [ ] Attack simulation works end-to-end

---

## 📁 Project Structure

```
SentryAI/
├── README.md                           # This file
├── CLAUDE.md                           # Project instructions for AI
├── SENTRAAI_WORKFLOW_FIXES.md          # Detailed workflow specification
├── docker-compose.yml                  # Full stack (production)
├── docker-compose.local.yml            # Local override (self-signed certs)
├── Caddyfile                           # Reverse proxy (production)
├── Caddyfile.local                     # Reverse proxy (local)
├── .env.example                        # Environment template
├── .env                                # Your secrets (gitignored)
├── neo4j/
│   └── init.cypher                     # Neo4j schema + showcase data
├── workflows/
│   ├── sentraai-soc-processing.json    # Main SOC workflow
│   └── sentraai-dashboard-api.json     # Dashboard API workflow
├── dashboard.html                      # Live dashboard (open in browser)
├── scripts/
│   └── test-attacks.py                 # Attack simulation CLI
└── docs/
    ├── architecture.md                 # System architecture details
    ├── setup-guide.md                  # Step-by-step deployment
    ├── api-spec.md                     # Webhook/API documentation
    └── user-manual.md                  # Operations guide
```

---

## 🎓 College Submission Deliverables

This prototype includes everything needed for a college submission:

| Deliverable | Status | Location |
|-------------|--------|----------|
| Working n8n workflow | ✅ | `workflows/sentraai-soc-processing.json` |
| Dashboard with graphs | ✅ | `dashboard.html` |
| Attack simulation | ✅ | `scripts/test-attacks.py` + Dashboard UI |
| Neo4j-style correlation | ✅ | Graph tab (4 visualization modes) |
| MITRE ATT&CK mapping | ✅ | AI output + Dashboard charts |
| Threat intelligence | ✅ | VirusTotal + AbuseIPDB integration |
| Error handling | ✅ | Retry, error outputs, error workflow |
| Documentation | ✅ | README, CLAUDE.md, SENTRAAI_WORKFLOW_FIXES.md |
| Deployment configs | ✅ | docker-compose, Caddyfile, .env.example |
| Sample data | ✅ | neo4j/init.cypher (5 attack campaigns, 22 alerts) |

---

## 🐛 Troubleshooting

| Issue | Solution |
|-------|----------|
| Workflow validation errors | Run validation in n8n UI, fix per `n8n-validation-expert` |
| AI Agent returns invalid JSON | Check Structured Output Parser schema matches exactly; enable `autoFix: true` |
| Neo4j connection refused | Use internal Docker hostname `neo4j:7474`, not `localhost` |
| Slack not sending | Verify webhook URL, check n8n execution logs for HTTP error |
| Webhook returns 500 | Check Error Handler output, verify Respond to Webhook nodes connected |
| Dashboard shows no data | Run attack simulations first, then click "Load Correlation Graph" |
| MCP won't connect | Ensure n8n running, API key set, same Docker network |

---

## 🔒 Security Considerations

- **Credentials**: Never commit `.env` or credentials. Use n8n Credentials UI only.
- **Encryption**: `N8N_ENCRYPTION_KEY` must be unique per deployment. **BACK IT UP!**
- **Network**: Neo4j only exposed internally. Caddy handles TLS termination.
- **Rate Limits**: VirusTotal (4/min free), AbuseIPDB (1000/day free).
- **Data Retention**: Configure n8n execution data retention (Settings → Executions).

---

## 📄 License & Attribution

College submission project. Built with n8n, OpenAI, and open-source threat intelligence APIs.

**Generated with Claude Code** — see `SENTRAAI_WORKFLOW_FIXES.md` for complete workflow specification.

---

## 🙏 Acknowledgments

- [n8n](https://n8n.io/) - Workflow automation platform
- [OpenAI](https://openai.com/) - GPT-5-mini for AI investigation
- [VirusTotal](https://www.virustotal.com/) - Threat intelligence
- [AbuseIPDB](https://www.abuseipdb.com/) - IP reputation
- [Neo4j](https://neo4j.com/) - Graph database
- [vis-network](https://visjs.github.io/vis-network/) - Graph visualization
- [Chart.js](https://www.chartjs.org/) - Analytics charts
- [Wazuh](https://wazuh.com/) - SIEM/XDR platform