# SentraAI - Project Status Tracker

**Last Updated:** 2026-10-04 (Auto-generated)
**Current Phase:** Pre-deployment / Workflow Configuration

---

## ✅ COMPLETED FIXES

### 1. Webhook Response Nodes (Fixed in `workflows/sentraai-soc-processing.json`)
| Node | Fix Applied |
|------|-------------|
| **Respond to Webhook - Success** | Added `responseData` with full investigation payload: `report_id`, `risk_level`, `risk_score`, `summary`, `findings`, `mitre_mapping`, `recommended_actions`, `uncertainty_notes`, `investigation`, `graph`, `stats` |
| **Respond to Webhook - Error** | Added `responseData` with error details: `status`, `message`, `node`, `errors` |

### 2. Dashboard (`dashboard.html`) - Fixed Mock Data Issue
| Issue | Fix Applied |
|-------|-------------|
| Dashboard generated fake mock investigations locally | **Removed `generateInvestigation()` call entirely** - now uses ONLY real workflow response |
| No validation of workflow completion | Added checks: throws error if `status === 'error'` or investigation data incomplete |
| No timeout for long AI investigations | Added 2-minute `AbortController` timeout |
| Silent acceptance of partial responses | Validates `risk_level` and `findings` exist in response |

### 3. Documentation Alignment
- `SENTRAAI_WORKFLOW_FIXES.md` - Complete specification for all required fixes
- `CLAUDE.md` - Updated project overview
- `README.md` - Complete with setup guide

---

## 🚨 CRITICAL - BLOCKING ISSUES (Workflow Will NOT Run)

These **must be fixed in n8n UI after import** - cannot be fixed in JSON alone due to credential IDs and sub-node connections.

### Enrichment Nodes (Disabled)
| Node | Current State | Required Action |
|------|---------------|-----------------|
| VirusTotal Enrichment | `"disabled": true` (line 59) | Enable node + configure `virustotalApi` credential |
| AbuseIPDB Enrichment | `"disabled": true` (line 78) | Enable node + configure `abuseipdbApi` credential |
| Neo4j Correlation | `"disabled": true` (line 100) | Enable node + configure `neo4jAuth` credential + add Cypher query |

### Configuration Nodes (Empty/Invalid)
| Node | Current State | Required Action |
|------|---------------|-----------------|
| Normalize Fields | Empty parameters (lines 37-39) | Add field mappings: `rule_id`, `rule_level`, `rule_description`, `mitre_technique`, `mitre_tactic`, `agent_name`, `agent_ip`, `srcip`, `user`, `timestamp` |
| Merge Threat Intel | `"mergeByFields": {"values": [{}]}` (invalid) | Set: `mode: "combineByFields"`, `keyField: "alert_id"` |
| Report High/Critical | Empty parameters (lines 243-245) | Add all investigation output fields |
| Report Low/Medium | Empty parameters (lines 253-255) | Add all investigation output fields |
| Report No IOCs | Empty parameters (lines 263-265) | Add default low-risk report fields |

### AI Investigation Agent (Incomplete)
| Component | Current State | Required Action |
|-----------|---------------|-----------------|
| **Tools** | None connected | Add 3 HTTP Request Tools as sub-nodes: VT Search, AbuseIPDB Check, Neo4j Query |
| **Output Parser** | Empty schema | Configure Structured Output Parser with JSON schema from spec |
| **Model Config** | Basic only | Verify: `gpt-5-mini`, `responsesApiEnabled: true`, temp 0.3, maxTokens 4000 |
| **Memory** | Connected but | Verify: BufferWindow, `sessionIdType: fromInput`, window 50 |

### Credentials (Missing - Must Create in n8n UI)
| Credential | Name | Type | Used By |
|------------|------|------|---------|
| VirusTotal API | `virustotalApi` | Predefined | VT Enrichment + AI Tool |
| AbuseIPDB API | `abuseipdbApi` | Predefined | AbuseIPDB Enrichment + AI Tool |
| Neo4j Basic Auth | `neo4jAuth` | HTTP Basic Auth | Neo4j Correlation + AI Tool |
| OpenAI API | `openAiApi` | OpenAI API | AI Agent Model |
| Slack Webhook | `slackWebhook` | HTTP Header Auth | Slack Notifications |
| SIEM API | `siemApi` | HTTP Header Auth | Store Report |

### Store Report Node
| Issue | Required Action |
|-------|-----------------|
| Placeholder URL `https://api.yoursiem.com/alerts/{{$json.report_id}}` | Update to actual SIEM endpoint |

### Workflow Settings
| Setting | Required |
|---------|----------|
| Error Workflow | Assign in Workflow Settings → Error Workflow |

---

## ⚠️ PARTIAL - NEEDS VERIFICATION

| Component | Status | Notes |
|-----------|--------|-------|
| IF Node Expressions | ✅ Fixed in JSON | Have `=` prefix: `={{$json.ioc_count}}` |
| Error Handler Wiring | ✅ Connected | All error outputs → Error Handler → Respond Error |
| Generate Graph Data | ✅ Complete | Builds vis-network graph from investigation output |
| AI Model/Memory/Parser Connections | ✅ Connected | Sub-nodes linked to AI Agent |

---

## 📋 DEPLOYMENT CHECKLIST

### Pre-Deployment (Do First)
- [ ] Generate all secrets: `N8N_ENCRYPTION_KEY`, `N8N_API_KEY`, DB passwords
- [ ] Create `.env` from `.env.example` with all values
- [ ] Add `127.0.0.1 sentryai.local` to `/etc/hosts` (local dev)
- [ ] Verify Docker & Docker Compose installed

### Deploy Stack
- [ ] `docker compose -f docker-compose.yml -f docker-compose.local.yml up -d`
- [ ] `docker compose ps` - all services healthy
- [ ] `curl -k https://sentryai.local/healthz` returns `{"status":"ok"}`

### n8n Configuration (Do After Deploy)
- [ ] Access https://sentryai.local, complete setup wizard
- [ ] Import `workflows/sentraai-soc-processing.json`
- [ ] **Fix all CRITICAL issues above in n8n UI**
- [ ] Create all 6 credentials in Settings → Credentials
- [ ] Configure AI Agent Tools (3 HTTP Request Tools)
- [ ] Configure Structured Output Parser schema
- [ ] Set Error Workflow in Workflow Settings
- [ ] Activate workflow

### Testing
- [ ] Open `dashboard.html` in browser
- [ ] Click "Simulate Attacks" → "SSH Brute Force"
- [ ] Verify report appears with REAL investigation data (not mock)
- [ ] Check n8n Executions tab - all nodes green
- [ ] Test Correlation Graph tab loads
- [ ] Run CLI: `python scripts/test-attacks.py --attacks ssh-brute`

---

## 📁 WORKFLOW FILES STATUS

| File | Status | Use Case |
|------|--------|----------|
| `workflows/sentraai-soc-processing.json` | **Needs UI fixes** | Main production workflow |
| `workflows/sentraai-full-workflow.json` | Has mocks | Testing without API keys |
| `workflows/sentraai-minimal.json` | Working | Basic testing (no AI/enrichment) |

---

## 🎯 NEXT ACTIONS (Priority Order)

1. **Deploy stack** (10 min)
2. **Import workflow + fix CRITICAL issues in n8n UI** (20-30 min)
3. **Configure all 6 credentials** (10 min)
4. **Test with dashboard** (5 min)
5. **If AI agent fails** → Use `sentraai-minimal.json` for basic flow validation first

---

## 📝 NOTES

- **Dashboard now validates real workflow output** - will show errors if workflow incomplete
- **Neo4j correlation is read-only** - pre-loaded with 5 campaigns/22 alerts via `init.cypher`
- **Graph grows only in dashboard localStorage** - not persisted back to Neo4j (would need write node)
- **MCP server disconnected** - not needed for core functionality