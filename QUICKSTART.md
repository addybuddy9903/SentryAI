# 🚀 SentraAI - Quick Start Guide

**Get running in 15 minutes for your college demo.**

---

## 📋 Prerequisites Checklist

- [ ] Docker Desktop installed and running
- [ ] Git installed
- [ ] Python 3.8+ installed (for attack simulator)
- [ ] API Keys ready:
  - [ ] VirusTotal (free: 4 req/min)
  - [ ] AbuseIPDB (free: 1000 req/day)
  - [ ] OpenAI (GPT-5-mini or GPT-4o-mini)
  - [ ] Slack Webhook (optional, for notifications)

---

## ⚡ 5-Minute Local Setup

### 1. Clone & Enter Directory
```bash
git clone <your-repo-url> SentryAI
cd SentryAI
```

### 2. Generate Secrets & Configure
```bash
# Generate all required secrets
N8N_ENCRYPTION_KEY=$(openssl rand -base64 32)
N8N_API_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -base64 24)
REDIS_PASSWORD=$(openssl rand -base64 24)
NEO4J_PASSWORD=$(openssl rand -base64 16)

# Create .env file
cat > .env <<EOF
N8N_HOST=sentryai.local
ACME_EMAIL=your@email.com
GENERIC_TIMEZONE=UTC

N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY}
N8N_API_KEY=${N8N_API_KEY}

POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}

REDIS_PASSWORD=${REDIS_PASSWORD}

NEO4J_PASSWORD=${NEO4J_PASSWORD}
NEO4J_AUTH=neo4j/${NEO4J_PASSWORD}

VIRUSTOTAL_API_KEY=your_vt_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
OPENAI_API_KEY=your_openai_key_here
SLACK_WEBHOOK_URL=your_slack_webhook_here
EOF
```

### 3. Add Local Domain to Hosts
```bash
# Windows (PowerShell as Admin)
echo "127.0.0.1 sentryai.local" >> C:\Windows\System32\drivers\etc\hosts

# Linux/Mac
echo "127.0.0.1 sentryai.local" | sudo tee -a /etc/hosts
```

### 4. Start the Stack
```bash
# Local development with self-signed certs
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d

# Wait 30-60 seconds for all services to be healthy
docker compose -f docker-compose.yml -f docker-compose.local.yml ps
```

### 5. Access n8n & Import Workflows
1. Open **https://sentryai.local** (accept self-signed cert warning)
2. Login: `admin@sentryai.local` / `admin123`
3. **Workflows → Import** → Select `workflows/sentraai-soc-processing.json`
4. **Workflows → Import** → Select `workflows/sentraai-dashboard-api.json`

### 6. Configure Credentials in n8n
Go to **Settings → Credentials** and create:

| Type | Name | Config |
|------|------|--------|
| VirusTotal API | `virustotalApi` | API Key |
| AbuseIPDB API | `abuseipdbApi` | API Key |
| HTTP Basic Auth | `neo4jAuth` | User: `neo4j`, Pass: from .env |
| OpenAI API | `openAiApi` | API Key |
| HTTP Header Auth | `slackWebhook` | Header: `Authorization`, Value: `Bearer YOUR_SLACK_WEBHOOK` |
| HTTP Header Auth | `siemApi` | Header: `Authorization`, Value: `Bearer YOUR_SIEM_TOKEN` |

### 7. Activate Workflows
- Open each workflow → Click **Activate** (top right)

---

## 🎯 Run Your First Demo

### Option A: Dashboard (Visual - Recommended for Presentation)
```bash
# Open dashboard.html in your browser
# Click "Simulate Attacks" tab → Click any attack button
# Watch "Reports" tab for investigation results
# Click "Correlation Graph" tab → "Load Correlation Graph"
```

### Option B: CLI Script (Automated)
```bash
# Install requests if needed
pip install requests

# Run all attacks (best for demo)
python scripts/test-attacks.py --all

# Run specific attacks
python scripts/test-attacks.py --attacks ssh-brute malware-hash phishing ransomware

# Interactive mode
python scripts/test-attacks.py -i
```

---

## 🎬 Demo Script for Presentation

### 1. Show Architecture (30 sec)
> "SentraAI ingests Wazuh alerts via webhook, extracts IOCs, enriches with VirusTotal/AbuseIPDB, correlates with Neo4j historical data, and uses GPT-5-mini for structured investigation."

### 2. Live Attack Simulation (2 min)
1. Open dashboard.html
2. Click **"Simulate Attacks"** tab
3. Click **"🦠 Cobalt Strike"** → Watch real-time investigation
4. Click **"🔒 LockBit Ransomware"** → Shows Critical risk
5. Click **"🎣 Credential Phishing"** → Shows High risk
6. Click **"✅ False Positive"** → Shows Low risk (no IOCs)

### 3. Correlation Graph (1 min)
1. Click **"Correlation Graph"** tab
2. Select **"🌳 Hierarchical"** → Click **"Load Correlation Graph"**
3. Show: Category → Time → Alert hierarchy
4. Click an alert node → Full investigation modal
5. Switch to **"🔗 Correlation Network"** → Show shared IOCs
6. Switch to **"🎯 MITRE ATT&CK Coverage"** → Show technique mapping

### 4. Analytics Dashboard (30 sec)
1. Click **"Analytics"** tab
2. Show: Risk distribution, Attack types, Timeline, Top MITRE techniques

### 5. n8n Execution View (30 sec)
1. Open n8n UI → **Executions** tab
2. Click latest execution → Show node-by-node flow
3. Highlight: AI Agent node with structured output

---

## 🔧 Common Issues & Fixes

| Problem | Solution |
|---------|----------|
| `docker compose` fails | Run `docker compose down -v` then `up -d` |
| n8n not accessible | Check `docker logs sentryai-n8n` |
| Webhook returns 500 | Check n8n Executions tab for error details |
| AI Agent fails | Verify OpenAI API key has credits; check model name (gpt-5-mini or gpt-4o-mini) |
| Neo4j connection error | Use `neo4j:7474` (internal), not `localhost` |
| Dashboard shows no data | Run attack simulations first, then refresh |
| Slack not sending | Verify webhook URL format: `https://hooks.slack.com/services/XXX/YYY/ZZZ` |

---

## 📁 Key Files for Submission

```
SentryAI/
├── README.md                      # Full documentation
├── QUICKSTART.md                  # This file
├── docker-compose.yml             # Production stack
├── docker-compose.local.yml       # Local dev override
├── .env.example                   # Template (commit this)
├── .env                           # Your secrets (DO NOT COMMIT)
├── workflows/
│   ├── sentraai-soc-processing.json   # Main workflow (24 nodes)
│   └── sentraai-dashboard-api.json    # Dashboard API
├── dashboard.html                 # Open in browser - no server needed!
├── scripts/
│   └── test-attacks.py            # CLI attack simulator
└── neo4j/
    └── init.cypher                # Schema + 5 attack campaigns (22 alerts)
```

---

## 🎓 Submission Checklist

- [ ] All workflows import and activate without errors
- [ ] Dashboard opens and shows correlation graphs
- [ ] At least 3 attack simulations work end-to-end
- [ ] Slack notification received for Critical alert
- [ ] Neo4j Browser shows pre-loaded attack campaigns
- [ ] Git repo has clean commits with meaningful messages
- [ ] README.md explains architecture and usage
- [ ] Demo video recorded (2-3 min)

---

## 🆘 Need Help?

1. Check n8n execution logs: **Executions tab → Click failed execution**
2. View container logs: `docker compose logs -f n8n`
3. Validate workflow in n8n: **Workflow → Validate**
4. Check dashboard browser console (F12) for JS errors

**Good luck with your submission! 🎓**