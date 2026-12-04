# SentraAI - SOC Alert Processing System

**A complete, production-ready n8n workflow for automated security alert investigation and response.**

---

## Project Overview

SentraAI is an automated Security Operations Center (SOC) alert processing system built on n8n. It ingests Wazuh security alerts via webhook, enriches them with threat intelligence from multiple sources, performs AI-powered investigation using OpenAI, and delivers structured investigation reports with automated notifications.

### Key Capabilities
- **Alert Ingestion**: Webhook endpoint for Wazuh/SIEM alerts
- **Threat Intelligence Enrichment**: VirusTotal, AbuseIPDB, Neo4j correlation
- **AI Investigation**: GPT-5-mini agent with structured JSON output
- **Risk-Based Routing**: Automatic escalation for High/Critical alerts
- **Notifications**: Slack alerts for high-risk findings
- **Storage**: Persistent report storage with webhook acknowledgment
- **Error Handling**: Comprehensive retry, error capture, and error workflow

---

## Architecture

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

## Tech Stack

| Component | Technology | Version/Details |
|-----------|------------|-----------------|
| **Workflow Engine** | n8n | Self-hosted, Docker, Queue Mode |
| **Reverse Proxy** | Caddy | Automatic HTTPS (Let's Encrypt) |
| **Database** | PostgreSQL | n8n workflow/execution storage |
| **Queue** | Redis | n8n queue mode (optional but recommended) |
| **Graph Database** | Neo4j | Alert correlation, IOC relationships |
| **AI Model** | OpenAI GPT-5-mini | Responses API, Structured Output |
| **Threat Intel** | VirusTotal, AbuseIPDB | REST APIs |
| **Notifications** | Slack | Incoming Webhook / Bot API |
| **Source SIEM** | Wazuh | JSON webhook payloads |

---

## Project Structure

```
SentryAI/
├── CLAUDE.md                          # This file
├── SENTRAAI_WORKFLOW_FIXES.md         # Detailed workflow specification
├── docker-compose.yml                 # Full stack deployment
├── Caddyfile                          # Reverse proxy config
├── .env.example                       # Environment template
├── neo4j/
│   └── init.cypher                    # Neo4j schema initialization
├── workflows/
│   └── sentraai-soc-processing.json   # Exported n8n workflow
├── docs/
│   ├── architecture.md                # System architecture details
│   ├── setup-guide.md                 # Step-by-step deployment
│   ├── api-spec.md                    # Webhook/API documentation
│   └── user-manual.md                 # Operations guide
├── scripts/
│   ├── test-workflow.sh               # Automated testing
│   └── backup.sh                      # Backup script
└── .claude/
    ├── skills/                        # General development skills
    └── agents/
        └── skills/                    # n8n-specific skills (symlinked)
```

---

## n8n Workflow Specification

### Workflow ID: `WIP8Wr5ZU8saSmws` (to be created)
### Node Count: 24 nodes

### Node Details

#### 1. Webhook - Alert Ingestion
- **Type**: `n8n-nodes-base.webhook`
- **Path**: `/wazuh/alert`
- **Method**: POST
- **Response Mode**: Response Node (manual)

#### 2. Extract IOCs
- **Type**: `n8n-nodes-base.code` (JavaScript)
- **Purpose**: Regex extraction of IPs, domains, hashes from alert
- **Mode**: Run Once for All Items

#### 3. Normalize & Deduplicate → **REPLACE WITH NATIVE**
- **Remove Duplicates**: `operation: removeItemsSeenInPreviousExecutions`
- **Edit Fields (Set)**: Normalize field names

#### 4. VirusTotal Enrichment
- **Type**: `n8n-nodes-base.httpRequest`
- **URL**: `https://www.virustotal.com/api/v3/intelligence/search`
- **Auth**: Predefined Credential `virustotalApi`
- **Error Handling**: `retryOnFail: true, maxTries: 3, waitBetweenTries: 5000, onError: continueErrorOutput`

#### 5. AbuseIPDB Enrichment
- **Type**: `n8n-nodes-base.httpRequest`
- **URL**: `https://api.abuseipdb.com/api/v2/check`
- **Auth**: Predefined Credential `abuseipdbApi`
- **Error Handling**: Same as above

#### 6. Neo4j Correlation
- **Type**: `n8n-nodes-base.httpRequest`
- **URL**: `http://neo4j:7474/db/neo4j/tx/commit` (internal Docker network)
- **Auth**: Generic `httpBasicAuth` (neo4j credentials)
- **Query**: Cypher for historical alert correlation by shared IOCs
- **Error Handling**: Same as above

#### 7. Merge Threat Intel
- **Type**: `n8n-nodes-base.merge`
- **Mode**: `combineByFields`
- **Key Field**: `alert_id`

#### 8. AI Investigation Agent ⭐ **CORE NODE**
- **Type**: `@n8n/n8n-nodes-langchain.agent`
- **Prompt Type**: `define`
- **System Message**: Senior SOC Analyst persona (see SENTRAAI_WORKFLOW_FIXES.md)
- **Model**: `@n8n/n8n-nodes-langchain.lmChatOpenAi`
  - Model: `gpt-5-mini` (or fallback `gpt-4o-mini`)
  - `responsesApiEnabled: true`
  - Temperature: 0.3, Max Tokens: 4000
- **Memory**: `@n8n/n8n-nodes-langchain.memoryBufferWindow`
  - `sessionIdType: fromInput`
  - `contextWindowLength: 50`
- **Output Parser**: `@n8n/n8n-nodes-langchain.outputParserStructured`
  - Schema: **See Structured Output Schema below**
  - `autoFix: true`
- **Tools** (3 HTTP Request Tools):
  1. **VirusTotal Search** - `query` parameter via `$fromAI`
  2. **AbuseIPDB Check** - `ipAddress` parameter via `$fromAI`
  3. **Neo4j Query** - `alertId` + `iocs` array via `$fromAI`

#### 9. Risk Routing - IF Nodes
- **Has IOCs?**: `{{ $json.ioc_count }} > 0` (note: `=` prefix required)
- **High/Critical Risk?**: `{{ $json.investigation.risk_level }}` equals "Critical" OR "High"

#### 10-12. Generate Reports (3 variants)
- **Type**: `n8n-nodes-base.editFields` (Set)
- **Variants**: High/Critical, Low/Medium, No IOCs

#### 13. Slack - High Risk Alert
- **Type**: `n8n-nodes-base.httpRequest` or `n8n-nodes-base.slack`
- **Error Handling**: Full retry + error output wiring

#### 14. Store Report
- **Type**: `n8n-nodes-base.httpRequest`
- **Option**: `alwaysOutputData: true`
- **Error Handling**: Full retry + error output wiring

#### 15. Respond to Webhook - Success
- **Type**: `n8n-nodes-base.respondToWebhook`
- **Status**: 200
- **Body**: `{status: "accepted", report_id, risk_level}`

#### 16. Respond to Webhook - Error
- **Type**: `n8n-nodes-base.respondToWebhook`
- **Status**: 500
- **Body**: `{status: "error", message, node}`

#### 17. Error Handler
- **Type**: `n8n-nodes-base.code` or `n8n-nodes-base.set`
- **Collects**: All error outputs (main[1]) from network nodes
- **Connects to**: Error Webhook Response

---

## Structured Output Parser Schema

The AI Investigation agent **must** output valid JSON matching this schema:

```json
{
  "type": "object",
  "properties": {
    "summary": {"type": "string", "description": "Executive summary of the investigation"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "type": {"type": "string", "enum": ["Malware", "Phishing", "Exploitation", "Reconnaissance", "Lateral Movement", "Data Exfiltration", "Policy Violation", "False Positive", "Other"]},
          "description": {"type": "string"},
          "evidence": {"type": "string"},
          "confidence": {"type": "string", "enum": ["High", "Medium", "Low"]}
        },
        "required": ["type", "description", "evidence", "confidence"]
      }
    },
    "mitre_mapping": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "technique_id": {"type": "string"},
          "technique_name": {"type": "string"},
          "tactic": {"type": "string"}
        },
        "required": ["technique_id", "technique_name", "tactic"]
      }
    },
    "risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
    "risk_level": {"type": "string", "enum": ["Critical", "High", "Medium", "Low"]},
    "recommended_actions": {"type": "array", "items": {"type": "string"}},
    "uncertainty_notes": {"type": "string"}
  },
  "required": ["summary", "findings", "mitre_mapping", "risk_score", "risk_level", "recommended_actions", "uncertainty_notes"]
}
```

---

## Sample Wazuh Payload for Testing

```json
{
  "id": "12345",
  "timestamp": "2026-10-26T10:00:00Z",
  "rule": {
    "id": "5710",
    "level": 10,
    "description": "SSHD authentication failed",
    "groups": ["authentication_failed", "sshd"],
    "mitre": {"id": "T1110", "technique": "Brute Force"}
  },
  "agent": {
    "id": "001",
    "name": "web-server-01",
    "ip": "10.0.1.50"
  },
  "data": {"srcip": "203.0.113.45", "user": "admin"},
  "full_log": "Oct 26 10:00:00 web-server-01 sshd[1234]: Failed password for admin from 203.0.113.45 port 22 ssh2",
  "location": "/var/log/auth.log"
}
```

---

## Deployment Guide

### Prerequisites
- VPS with Docker & Docker Compose (Hetzner CX22 recommended ~€4/mo)
- Domain name with DNS control
- API Keys: VirusTotal, AbuseIPDB, OpenAI, Slack

### Quick Start

```bash
# 1. Clone & configure
git clone <your-repo> SentryAI
cd SentryAI
cp .env.example .env
# Edit .env with your secrets

# 2. Deploy stack
docker compose up -d

# 3. Verify services
docker compose ps
curl -k https://yourdomain.com/healthz

# 4. Access n8n
open https://yourdomain.com
# Complete setup wizard

# 5. Import workflow
# In n8n UI: Workflows → Import → workflows/sentraai-soc-processing.json

# 6. Configure credentials in n8n
# Settings → Credentials → Add all 6 credential types

# 7. Activate workflow & test
# Use scripts/test-workflow.sh
```

### Environment Variables (.env)

```bash
# n8n
N8N_ENCRYPTION_KEY=<generate: openssl rand -base64 32>
N8N_HOST=yourdomain.com
N8N_PROTOCOL=https
N8N_PORT=5678
WEBHOOK_URL=https://yourdomain.com

# PostgreSQL
POSTGRES_DB=n8n
POSTGRES_USER=n8n
POSTGRES_PASSWORD=<secure-password>

# Redis
REDIS_PASSWORD=<secure-password>

# Neo4j
NEO4J_AUTH=neo4j/<secure-password>
NEO4J_PLUGINS=["apoc"]

# Caddy
ACME_EMAIL=your@email.com

# API Keys (also configure in n8n Credentials UI)
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OPENAI_API_KEY=
SLACK_WEBHOOK_URL=
```

---

## Available Skills (Local)

All n8n skills are available in `.claude/skills/` and `.agents/skills/`:

| Skill | Purpose |
|-------|---------|
| `n8n-agents` | AI Agent design (Agent vs Chain vs Classifier) |
| `n8n-workflow-patterns` | Proven architectural patterns |
| `n8n-node-configuration` | Operation-aware node setup |
| `n8n-validation-expert` | Fix validation errors |
| `n8n-error-handling` | Retry, error outputs, error workflows |
| `n8n-expression-syntax` | Expression syntax & debugging |
| `n8n-subworkflows` | Reusable modular workflows |
| `n8n-code-javascript` | Code node best practices |
| `n8n-self-hosting` | Docker deployment guide |
| `n8n-mcp-tools-expert` | MCP tool usage (when connected) |
| `using-n8n-mcp-skills` | Entry point for all n8n skills |

**Usage**: Reference skills when building/modifying workflow. Example:
> "Following `n8n-agents` skill, configure the AI Investigation node with Structured Output Parser..."

---

## MCP Server Status

**Current**: ❌ **Disconnected** (`ECONNREFUSED`)

The n8n-mcp server is configured but not connecting. This is likely because:
1. n8n isn't running yet (deploy stack first)
2. MCP container not on same Docker network
3. n8n API key not configured in MCP

**Workaround**: Use local skills (above) + manual n8n UI for now. Fix MCP after deployment.

**To Fix Later**:
```yaml
# In docker-compose.yml, add MCP service on same network:
services:
  n8n-mcp:
    image: n8n-mcp:latest
    network_mode: service:n8n  # Share network with n8n
    environment:
      N8N_API_URL: http://n8n:5678
      N8N_API_KEY: ${N8N_API_KEY}
```

---

## Testing Checklist

### Pre-Deployment
- [ ] All `.env` values filled
- [ ] `docker compose config` validates
- [ ] Domain DNS resolves to server IP

### Post-Deployment
- [ ] n8n UI loads at `https://yourdomain.com`
- [ ] Neo4j Browser at `https://yourdomain.com:7473` (or port-forward)
- [ ] Workflow imports without errors
- [ ] All 6 credential types configured
- [ ] `validate_workflow` returns zero errors
- [ ] Test payload processes successfully
- [ ] Slack notification received for High/Critical
- [ ] Webhook returns 200 with report_id
- [ ] Error workflow triggers on forced failure

### College Submission
- [ ] Architecture diagram created
- [ ] Setup guide documented
- [ ] API spec with examples
- [ ] Demo video recorded
- [ ] Git repo clean with commits
- [ ] README with 30-second pitch

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Workflow validation errors | Run `validate_workflow`, fix each error per `n8n-validation-expert` |
| AI Agent returns invalid JSON | Check Structured Output Parser schema matches exactly; enable `autoFix: true` |
| Neo4j connection refused | Use internal Docker hostname `neo4j:7474`, not `localhost` |
| Slack not sending | Verify webhook URL, check n8n execution logs for HTTP error |
| Webhook returns 500 | Check Error Handler output, verify Respond to Webhook nodes connected |
| MCP won't connect | Ensure n8n running, API key set, same Docker network |

---

## Security Considerations

- **Credentials**: Never commit `.env` or credentials. Use n8n Credentials UI only.
- **Encryption**: `N8N_ENCRYPTION_KEY` must be unique per deployment.
- **Network**: Neo4j only exposed internally. Caddy handles TLS termination.
- **Rate Limits**: VirusTotal (4/min free), AbuseIPDB (1000/day free). Implement caching if needed.
- **Data Retention**: Configure n8n execution data retention (Settings → Executions).

---

## Development Workflow

### Making Changes
1. Edit workflow in n8n UI
2. Export workflow JSON to `workflows/sentraai-soc-processing.json`
3. Commit changes with descriptive message
4. Test with `scripts/test-workflow.sh`

### Adding Features
- Use `n8n-subworkflows` for reusable logic
- Follow `n8n-workflow-patterns` for architecture
- Validate with `n8n-validation-expert` before committing

### Debugging
- Check execution logs in n8n UI (Executions tab)
- Use `n8n-expression-syntax` for expression debugging
- Enable debug mode on nodes for detailed I/O

---

## License & Attribution

College submission project. Built with n8n, OpenAI, and open-source threat intelligence APIs.

**Generated with Claude Code** — see `SENTRAAI_WORKFLOW_FIXES.md` for complete workflow specification.