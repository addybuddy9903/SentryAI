# SentraAI - Setup Files Quick Reference

This directory contains everything needed to deploy SentraAI on a new machine.

---

## 📁 File Overview

| File | Purpose | Platform |
|------|---------|----------|
| `CLAUDE-SETUP.md` | **Main setup guide** - Read this first! Step-by-step instructions for Claude Code | All |
| `setup.ps1` | Automated PowerShell setup script | Windows |
| `setup.sh` | Automated Bash setup script | Linux/macOS |
| `verify-setup.ps1` | Post-setup verification script | Windows |
| `verify-setup.sh` | Post-setup verification script | Linux/macOS |
| `docker-compose.yml` | Production Docker stack | All |
| `docker-compose.local.yml` | Local development override | All |
| `.env.example` | Environment template | All |
| `Caddyfile` | Production Caddy config | All |
| `Caddyfile.local` | Local Caddy config (self-signed) | All |
| `neo4j/init.cypher` | Neo4j schema + attack scenarios | All |
| `workflows/sentraai-soc-processing.json` | n8n workflow export | All |
| `sentryai.local.pem/key` | Local TLS certificates | All |

---

## 🚀 Quick Start

### Windows (PowerShell as Administrator)
```powershell
# 1. Run automated setup
.\setup.ps1

# 2. Verify deployment
.\verify-setup.ps1

# 3. Open browser and complete n8n setup
# https://sentryai.local
```

### Linux/macOS
```bash
# 1. Run automated setup
bash setup.sh

# 2. Verify deployment
bash verify-setup.sh

# 3. Open browser and complete n8n setup
# https://sentryai.local
```

---

## 📋 Manual Steps (After Scripts)

The scripts handle infrastructure. You **must** do these in n8n UI:

1. **Open** https://sentryai.local
2. **Login**: `admin@sentryai.local` / `admin123`
3. **CHANGE PASSWORD** immediately
4. **Import Workflow**: Workflows → Import → `workflows/sentraai-soc-processing.json`
5. **Add 6 Credentials** in Settings → Credentials:
   - OpenAI API
   - VirusTotal API (header: `x-apikey`)
   - AbuseIPDB API (header: `Key`)
   - Neo4j Basic Auth (`neo4j` / password from `.env`)
   - Slack Webhook (optional)
   - SIEM API (optional)
6. **Map credentials** to workflow nodes
7. **Activate** workflow
8. **Test**: `cd scripts && python test-attacks.py --all`

---

## 🔐 Generated Secrets

After running setup, check `generated-secrets.txt` for:
- `N8N_ENCRYPTION_KEY` - **CRITICAL: Save for disaster recovery!**
- `N8N_API_KEY` - For API access
- `POSTGRES_PASSWORD`
- `REDIS_PASSWORD`
- `NEO4J_PASSWORD`

---

## 🐳 Docker Services

| Service | Port | Purpose |
|---------|------|---------|
| Caddy | 80, 443 | Reverse proxy + HTTPS |
| n8n | 5678 | Workflow engine |
| n8n Worker | - | Queue execution |
| PostgreSQL | 5432 | n8n database |
| Redis | 6379 | Queue backend |
| Neo4j | 7474, 7687 | Graph database |
| n8n MCP | 3000 | AI agent management |

---

## 🧪 Testing

```bash
# Run all attack simulations
python scripts/test-attacks.py --all --url https://sentryai.local/webhook/wazuh/alert

# Run specific attacks
python scripts/test-attacks.py --attacks ssh-brute malware-hash phishing

# Interactive mode
python scripts/test-attacks.py -i
```

---

## 📊 Dashboard

Open `dashboard.html` in browser to visualize attack graphs.

---

## 🆘 Troubleshooting

| Issue | Fix |
|-------|-----|
| Ports in use | Stop conflicting services, or change ports in docker-compose |
| Neo4j unhealthy | Wait 60s, check `docker logs sentryai-neo4j` |
| n8n not accessible | Check `C:\Windows\System32\drivers\etc\hosts` has `127.0.0.1 sentryai.local` |
| Cert errors | Use `mkcert -install` and regenerate certs, or use HTTP locally |
| Workflow errors | Check n8n Executions tab, verify all credentials mapped |

---

## 📚 Full Documentation

- `CLAUDE.md` - Complete project documentation
- `CLAUDE-SETUP.md` - This setup guide (read by Claude Code)
- `SENTRAAI_WORKFLOW_FIXES.md` - Workflow node specifications
- `docs/setup-guide.md` - Detailed deployment guide
- `docs/architecture.md` - System architecture
- `docs/api-spec.md` - Webhook/API documentation

---

## 🎯 Success Checklist

- [ ] All 7 containers healthy
- [ ] n8n UI loads at https://sentryai.local
- [ ] Workflow imported and active
- [ ] All 6 credential types configured
- [ ] Test attacks return 200 with `report_id`
- [ ] Dashboard shows attack graph
- [ ] No errors in n8n executions