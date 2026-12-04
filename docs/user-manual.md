# SentraAI - User Manual

## Overview

SentraAI is an automated SOC alert processing system that:
1. Receives Wazuh/SIEM alerts via webhook
2. Extracts IOCs (IPs, domains, hashes, URLs)
3. Enriches with threat intelligence (VirusTotal, AbuseIPDB)
4. Correlates with historical data (Neo4j graph)
5. Performs AI investigation (GPT-5-mini)
6. Routes by risk level and generates reports
7. Notifies via Slack and stores in SIEM

---

## Dashboard Guide

### Accessing the Dashboard
Open `dashboard.html` in any modern browser (Chrome, Firefox, Edge). No server required - uses localStorage for report persistence.

### Tab Overview

#### 📋 Reports Tab
View all investigation reports with:
- **Risk Badge**: Color-coded (Critical/High/Medium/Low)
- **Metadata**: Rule, MITRE, Agent, Source IP, User
- **Summary**: AI-generated executive summary
- **Findings**: Detailed findings with evidence & confidence
- **Actions**: Recommended remediation steps
- **Expand**: Click "▼ Show full JSON" for raw data

**Actions**:
- **Send Alert → Investigate**: Manual webhook test (requires n8n running)
- **Clear**: Remove all local reports

#### 🎯 Simulate Attacks Tab
One-click attack simulation for demos/testing:

| Button | Attack Type | MITRE | Risk | Key IOCs |
|--------|-------------|-------|------|----------|
| 🔐 SSH Brute Force | Brute Force | T1110 | High | 203.0.113.45 |
| 🦠 Cobalt Strike | Malware Execution | T1059 | Critical | 198.51.100.23, SHA256 hash |
| 🎣 Credential Phishing | Phishing | T1566 | High | payroll-services-xyz.com |
| ➡️ PsExec Lateral | Lateral Movement | T1021 | Critical | 10.0.1.50 → 10.0.4.20 |
| 📤 Data Exfiltration | Exfiltration | T1041 | Critical | 45.77.123.89, 2.1GB |
| 🔒 LockBit Ransomware | Ransomware | T1486 | Critical | .lockbit extension |
| 🌐 Log4Shell Exploit | Exploit Public App | T1190 | Critical | JNDI payload |
| ✅ False Positive | Policy Violation | T1110.003 | Low | 10.0.5.50 (internal) |

**Usage**: Click any button → Watch "Reports" tab for results

#### 🕸️ Correlation Graph Tab
Neo4j-style graph visualizations (4 modes):

**1. Hierarchical (Default)**
- Category → Time Period → Alert hierarchy
- Best for: Understanding attack patterns over time
- Click alert nodes for full report modal

**2. Correlation Network**
- Alerts connected by shared IOCs
- Best for: Finding related attacks
- Dashed purple lines = shared IOC correlations

**3. Timeline**
- Chronological left-to-right flow
- Best for: Incident timeline analysis

**4. MITRE ATT&CK Coverage**
- Alerts connected to MITRE techniques
- Diamond nodes = techniques (colored by tactic)
- Best for: Coverage assessment

**Graph Controls**:
- **Dropdown**: Select visualization mode
- **Load Correlation Graph**: Build graph from local investigation data (no separate API needed)
- **Export**: Download graph as JSON
- **Pan/Zoom**: Mouse drag + scroll
- **Click Node**: Show report modal (alerts/categories)
- **Double-click**: Center on node

**Legend** (auto-updates per mode):
- Red boxes = Alerts (border = risk level)
- Blue circles = IOCs
- Yellow diamonds = MITRE techniques
- Green squares = Agents
- Red outlined boxes = Categories
- Purple dashed lines = Correlations

#### 📊 Analytics Tab
Auto-generated charts from local reports:
- **Risk Distribution**: Doughnut chart (Critical/High/Medium/Low)
- **Attack Types**: Horizontal bar chart
- **Timeline (24h)**: Line chart by hour
- **Top 10 MITRE Techniques**: Horizontal bar chart

**Refresh**: Click "Refresh Stats" in right panel

---

## n8n Workflow Operations

### Accessing n8n
- URL: https://sentryai.local (or your domain)
- Default: admin@sentryai.local / admin123

### Workflow Management

#### View Executions
1. Click **Executions** (left sidebar)
2. Filter by: Workflow, Status, Date
3. Click execution → View node-by-node flow
4. Click any node → View input/output data

#### Debug Failed Execution
1. Find red (failed) execution
2. Click to open
3. Red nodes show error - click for details
4. Fix issue → Click **Retry** (top right)

#### Manual Trigger
1. Open workflow
2. Click **Execute Workflow** (top right)
3. Select "Test" mode
4. Provide test payload in webhook node

#### Activate/Deactivate
- Toggle switch in top-right of workflow editor
- Active = webhook responds to requests
- Inactive = webhook returns 404

---

## Credential Management

### Adding Credentials
1. **Settings** → **Credentials** → **New Credential**
2. Select type:
   - **VirusTotal API** → API Key
   - **AbuseIPDB API** → API Key
   - **HTTP Basic Auth** → User/Pass (for Neo4j)
   - **OpenAI API** → API Key
   - **HTTP Header Auth** → Header name/value (Slack, SIEM)
3. Name must match workflow references exactly

### Updating Credentials
1. Settings → Credentials → Click credential
2. Update values → Save
3. Workflows using it automatically pick up changes

### Credential References in Workflows
| Node | Credential Name | Type |
|------|-----------------|------|
| VirusTotal Enrichment | `virustotalApi` | VirusTotal API |
| AbuseIPDB Enrichment | `abuseipdbApi` | AbuseIPDB API |
| Neo4j Correlation | `neo4jAuth` | HTTP Basic Auth |
| OpenAI Chat Model | `openAiApi` | OpenAI API |
| Slack Alert | `slackWebhook` | HTTP Header Auth |
| Store Report | `siemApi` | HTTP Header Auth |

---

## Attack Simulation

### Dashboard (Visual)
Open `dashboard.html` → **Simulate Attacks** tab → Click buttons

### CLI Script
```bash
cd scripts

# All attacks (demo)
python test-attacks.py --all

# Specific attacks
python test-attacks.py --attacks ssh-brute phishing ransomware

# Critical only (quick demo)
python test-attacks.py --attacks ssh-brute malware-hash lateral-movement data-exfil ransomware web-exploit

# Interactive
python test-attacks.py -i

# Custom webhook
python test-attacks.py --url https://yourdomain.com/webhook/wazuh/alert --all
```

### Windows Batch File
```cmd
scripts\run-demo.bat
```

### Direct curl
```bash
curl -X POST https://sentryai.local/webhook/wazuh/alert \
  -H "Content-Type: application/json" \
  -d @sample-alerts/ssh-brute.json
```

---

## Report Interpretation

### Risk Levels
| Level | Score | Meaning | Action |
|-------|-------|---------|--------|
| **Critical** | 80-100 | Active breach, immediate threat | **Isolate, engage IR team NOW** |
| **High** | 60-79 | Likely compromise, active attack | **Contain, investigate within 1hr** |
| **Medium** | 30-59 | Suspicious activity, potential threat | **Investigate within 4hrs** |
| **Low** | 0-29 | Policy violation, false positive | **Review, tune rules if needed** |

### Report Fields
| Field | Description |
|-------|-------------|
| `report_id` | Unique investigation identifier |
| `risk_level` | Critical/High/Medium/Low |
| `risk_score` | 0-100 numeric score |
| `summary` | Executive summary (1-2 paragraphs) |
| `findings` | Array of typed findings with evidence |
| `mitre_mapping` | ATT&CK technique mappings |
| `recommended_actions` | Prioritized remediation steps |
| `uncertainty_notes` | Analyst caveats and unknowns |

### Finding Types
- **Malware**: Malicious software detected
- **Phishing**: Credential harvesting/social engineering
- **Exploitation**: Vulnerability exploitation attempt
- **Reconnaissance**: Information gathering
- **Lateral Movement**: Network traversal
- **Data Exfiltration**: Unauthorized data transfer
- **Policy Violation**: Internal policy breach
- **False Positive**: Benign activity misclassified
- **Other**: Uncategorized

### Confidence Levels
- **High**: Multiple corroborating sources
- **Medium**: Strong indicators, some uncertainty
- **Low**: Single indicator, needs validation

---

## Graph Analysis Guide

### Reading Correlation Graphs

**Shared IOCs** (Correlation Network mode):
- Two alerts connected by dashed purple line
- Hover edge → Shows shared IOC value
- Indicates: Same attacker, same campaign, or related activity

**MITRE Coverage** (MITRE mode):
- Alerts connect to technique diamonds
- Technique color = tactic (Red=Initial Access, Orange=Execution, etc.)
- Multiple alerts sharing technique = pattern

**Hierarchical** (Default):
- Top level: Attack category (Brute Force, Malware, Phishing, etc.)
- Middle: Time buckets (hourly)
- Bottom: Individual alerts
- Risk color on alert borders

### Investigation Workflow
1. **Start**: Correlation Graph → Hierarchical view
2. **Identify**: Look for Critical/High alerts (red/orange borders)
3. **Drill**: Click alert → Full report modal
4. **Correlate**: Switch to Correlation Network → Find related alerts
5. **Map**: Switch to MITRE → See technique coverage
6. **Timeline**: Switch to Timeline → Understand sequence
7. **Act**: Follow recommended_actions from report

---

## Slack Notifications

### Format
```
🚨 SentraAI High/Critical Alert
*Report ID:* INV-20261026-abc123
*Alert ID:* ssh-1703123456
*Risk Level:* High (Score: 85)
*Summary:* SSH brute force from 203.0.113.45...
*Top Finding:* Brute Force — High-volume SSH auth failures...
*MITRE:* T1110.001 - Password Guessing
*Actions:* Block 203.0.113.45 at firewall, Force password reset...
```

### Channel Setup
1. Create Slack App → Incoming Webhooks
2. Enable for channel `#security-alerts`
3. Copy webhook URL → Add to `.env` and n8n credentials
4. Test: `curl -X POST -H 'Content-type: application/json' --data '{"text":"Test"}' WEBHOOK_URL`

---

## Maintenance Tasks

### Daily
- [ ] Check n8n Executions for failures
- [ ] Verify Slack notifications delivering
- [ ] Monitor dashboard stats

### Weekly
- [ ] Review false positives → Tune Wazuh rules
- [ ] Check API rate limits (VT, AbuseIPDB)
- [ ] Verify Neo4j correlations updating

### Monthly
- [ ] Update n8n: `docker compose pull && docker compose up -d`
- [ ] Rotate API keys (VT, AbuseIPDB, OpenAI)
- [ ] Backup n8n data and Neo4j
- [ ] Review and update AI agent system prompt

---

## Troubleshooting Quick Reference

| Symptom | Check | Fix |
|---------|-------|-----|
| No reports in dashboard | Run attack simulation | Click Simulate Attacks button |
| Graph empty | No data in n8n | Run attacks, then Load Correlation Graph |
| Webhook 500 | n8n execution logs | Check Executions tab for error |
| AI Agent fails | OpenAI API key/credits | Verify key in n8n credentials |
| Neo4j error | Connection refused | Use `neo4j:7474` internal hostname |
| Slack not sending | Webhook URL format | Must be `https://hooks.slack.com/services/...` |
| Dashboard charts empty | No local reports | Run simulations, localStorage stores them |
| n8n not starting | Port conflict | Check 5678, 80, 443 not in use |

---

## Keyboard Shortcuts (Dashboard)

| Key | Action |
|-----|--------|
| `Ctrl+Enter` | Send alert (Reports tab) |
| `Tab` | Navigate between elements |
| `Enter` | Activate focused button |
| `Esc` | Close report modal |

---

## Support

### Logs
```bash
# n8n application logs
docker compose logs -f n8n

# All services
docker compose logs -f

# Specific service
docker compose logs neo4j
```

### Health Checks
```bash
# n8n
curl -k https://sentryai.local/healthz

# Neo4j
docker compose exec neo4j cypher-shell -u neo4j -p $NEO4J_PASSWORD "RETURN 1"

# PostgreSQL
docker compose exec postgres pg_isready -U n8n -d n8n

# Redis
docker compose exec redis redis-cli -a $REDIS_PASSWORD ping
```

### Reset Everything (Development)
```bash
docker compose down -v
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```