# SentraAI - System Architecture

## Overview

SentraAI is an automated Security Operations Center (SOC) alert processing system built on n8n. It ingests Wazuh security alerts via webhook, enriches them with threat intelligence, performs AI-powered investigation, and delivers structured investigation reports.

---

## Component Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SENTRAAI SYSTEM ARCHITECTURE                        │
└─────────────────────────────────────────────────────────────────────────────┘

┌──────────┐     ┌─────────────┐     ┌──────────────┐     ┌────────────────┐
│  Wazuh   │────▶│   Caddy     │────▶│   n8n Webhook │────▶│  n8n Workflow  │
│  / SIEM  │     │  (TLS Term) │     │  (Entry Point)│     │  (Processing)  │
└──────────┘     └─────────────┘     └──────────────┘     └───────┬────────┘
                                                                   │
                    ┌──────────────────────────────────────────────┼──────────┐
                    │                                              │          │
                    ▼                                              ▼          ▼
            ┌───────────────┐                              ┌──────────────┐ ┌──────────┐
            │  PostgreSQL   │                              │    Redis     │ │  Neo4j   │
            │ (n8n Storage) │                              │   (Queue)    │ │ (Graph)  │
            └───────────────┘                              └──────────────┘ └──────────┘
                    │                                              │          │
                    └──────────────────────────────────────────────┘          │
                                                                              │
                    ┌─────────────────────────────────────────────────────────┘
                    ▼
            ┌───────────────┐
            │  OpenAI API   │
            │  (GPT-5-mini) │
            └───────────────┘
                    │
        ┌───────────┼───────────┐
        ▼           ▼           ▼
   ┌────────┐ ┌──────────┐ ┌─────────┐
   │ Virus- │ │ AbuseIP- │ │  Neo4j  │
   │ Total  │ │ DB       │ │ Query   │
   └────────┘ └──────────┘ └─────────┘
        │           │           │
        └───────────┼───────────┘
                    ▼
            ┌───────────────┐
            │ AI Agent      │
            │ (Structured   │
            │  Output)      │
            └───────────────┘
                    │
        ┌───────────┼───────────┐
        ▼           ▼           ▼
   ┌────────┐ ┌──────────┐ ┌─────────┐
   │ Slack  │ │  SIEM    │ │ Dashboard│
   │ Alert  │ │  Store   │ │   API    │
   └────────┘ └──────────┘ └─────────┘
```

---

## Data Flow

### 1. Alert Ingestion
- Wazuh sends JSON alerts to `POST /webhook/wazuh/alert`
- n8n webhook node receives and passes to workflow

### 2. IOC Extraction (Code Node)
- Regex patterns extract: IPs, domains, hashes (MD5/SHA1/SHA256), URLs
- Filters private IPs (RFC 1918) and common false positive domains
- Outputs structured `iocs` object + `ioc_count`

### 3. Deduplication & Normalization
- **Remove Duplicates**: Prevents reprocessing same alert_id
- **Edit Fields (Set)**: Normalizes field names for consistent access

### 4. Threat Intelligence Enrichment (Parallel)
| Service | Purpose | Rate Limit |
|---------|---------|------------|
| VirusTotal | File/URL/IP reputation, behavioral analysis | 4 req/min (free) |
| AbuseIPDB | IP abuse confidence, reports, geolocation | 1000 req/day (free) |
| Neo4j | Historical correlation via shared IOCs | Unlimited (local) |

All nodes: `retryOnFail: true, maxTries: 3, waitBetweenTries: 5000, continueOnFail: true`

### 5. Merge Threat Intel
- **Merge Node** (combineByFields): Joins enrichment results on `alert_id`

### 6. AI Investigation Agent
- **Model**: GPT-5-mini (Responses API, temp 0.3, maxTokens 4000)
- **Memory**: BufferWindow (sessionId from alert_id, 50 message window)
- **Output Parser**: Structured JSON schema with `autoFix: true`
- **Tools** (HTTP Request Tools):
  1. VirusTotal Search - query additional IOCs
  2. AbuseIPDB Check - check IP reputation
  3. Neo4j Query - correlate with historical alerts

### 7. Risk Routing (IF Nodes)
- **Has IOCs?**: `ioc_count > 0`
- **High/Critical Risk?**: `investigation.risk_level IN ['Critical', 'High']`

### 8. Report Generation (3 Variants)
| Path | Condition | Escalation |
|------|-----------|------------|
| High/Critical | Has IOCs + Risk ≥ High | Slack + Store + Webhook 200 |
| Low/Medium | Has IOCs + Risk < High | Store + Webhook 200 |
| No IOCs | No IOCs extracted | Store + Webhook 200 (Low risk) |

### 9. Notification & Storage
- **Slack**: Formatted message with risk, findings, MITRE, actions
- **Store Report**: HTTP POST to SIEM/API with full report
- **Respond to Webhook**: 200 success or 500 error response

### 10. Error Handling
- All network nodes: Error output (main[1]) → Error Handler
- **Error Handler** (Code Node): Collects all errors, formats for error response
- **Respond to Webhook - Error**: Returns 500 with error details

---

## Database Schema

### PostgreSQL (n8n Internal)
- Workflow definitions
- Execution history
- Credentials (encrypted)
- User management

### Neo4j (Graph Database)
```
(:Alert)-[:HAS_IOC]->(:IOC)
(:Alert)-[:USES_TECHNIQUE]->(:MITRE)
(:Alert)-[:FROM_AGENT]->(:Agent)
(:Alert)-[:NEXT_IN_CHAIN]->(:Alert)
(:Alert)-[:EXPLOITS_CVE]->(:CVE)
(:Alert)-[:USES_MALWARE]->(:Malware)
(:Alert)-[:USES_TOOL]->(:Tool)
(:Campaign)-[:CONTAINS_ALERT]->(:Alert)
(:ThreatActor)-[:USES_TECHNIQUE]->(:MITRE)
(:ThreatActor)-[:USES_MALWARE]->(:Malware)
(:Malware)-[:USES_TECHNIQUE]->(:MITRE)
(:CVE)-[:EXPLOITS_TECHNIQUE]->(:MITRE)
(:Tool)-[:ENABLES_TECHNIQUE]->(:MITRE)
```

**Pre-loaded Showcase Data** (init.cypher):
- 14 MITRE Tactics, 25 Techniques
- 5 Threat Actors (APT29, APT28, Lazarus, FIN7, LockBit)
- 10 Malware Families
- 8 Offensive Tools
- 8 Key CVEs
- 5 Sample Agents
- 5 Attack Campaigns (22 alerts total)

---

## AI Agent Output Schema

```json
{
  "summary": "string - Executive summary",
  "findings": [{
    "type": "enum[Malware,Phishing,Exploitation,Reconnaissance,Lateral Movement,Data Exfiltration,Policy Violation,False Positive,Other]",
    "description": "string",
    "evidence": "string",
    "confidence": "enum[High,Medium,Low]"
  }],
  "mitre_mapping": [{
    "technique_id": "string (e.g., T1110.001)",
    "technique_name": "string",
    "tactic": "string (e.g., Credential Access)"
  }],
  "risk_score": "integer (0-100)",
  "risk_level": "enum[Critical,High,Medium,Low]",
  "recommended_actions": ["string"],
  "uncertainty_notes": "string"
}
```

**Risk Scoring**:
- Critical: 80-100
- High: 60-79
- Medium: 30-59
- Low: 0-29

---

## Deployment Topology

### Production (docker-compose.yml)
- Caddy: Ports 80, 443 (auto HTTPS via Let's Encrypt)
- n8n: Port 5678 (internal only)
- PostgreSQL: Port 5432 (internal)
- Redis: Port 6379 (internal)
- Neo4j: Ports 7474, 7687 (internal)
- n8n-mcp: Port 3000 (internal)

### Local Development (docker-compose.local.yml)
- Caddy: Ports 80, 443 (self-signed certs for sentryai.local)
- All other services same as production
- n8n accessible at https://sentryai.local

---

## Security Considerations

1. **Credentials**: Never in code/env files committed to git. Use n8n Credentials UI.
2. **Encryption**: `N8N_ENCRYPTION_KEY` must be 32-byte base64. **BACKUP THIS KEY.**
3. **Network**: Neo4j, PostgreSQL, Redis only on internal Docker network.
4. **TLS**: Caddy handles automatic HTTPS (production) or self-signed (local).
5. **Rate Limits**: Respect VirusTotal/AbuseIPDB limits. Implement caching if needed.
6. **Data Retention**: Configure n8n execution retention (Settings → Executions).

---

## Scaling Considerations

| Component | Scaling Strategy |
|-----------|-----------------|
| n8n | Queue mode with Redis + multiple workers |
| PostgreSQL | Read replicas for dashboard queries |
| Neo4j | Causal clustering for HA |
| Redis | Cluster mode for high throughput |
| AI Agent | Consider async processing for high volume |

---

## Monitoring & Observability

- n8n: Built-in metrics (`N8N_METRICS_ENABLED=true`)
- Executions: Full history in n8n UI (Executions tab)
- Logs: `docker compose logs -f n8n`
- Health: `curl https://yourdomain.com/healthz`
- Neo4j: Browser at `:7474` for graph visualization