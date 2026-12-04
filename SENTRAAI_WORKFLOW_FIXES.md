# SentraAI - SOC Alert Processing: Complete Fix Plan

## Current State
- Workflow ID: WIP8Wr5ZU8saSmws
- 24 nodes (19 original + 5 added)
- Multiple validation errors need fixing

---

## 1. AI Investigation Node - COMPLETE RECONFIGURATION

### Node Parameters:
```
promptType: "define"
text: "Investigate this security alert and provide a structured analysis. Alert: {{ JSON.stringify($json) }}"
hasOutputParser: true
options:
  systemMessage: |
    You are a Senior SOC Analyst investigating security alerts from Wazuh. Your job is to analyze the alert, enrich it with threat intelligence, correlate with historical data, and provide a structured investigation report.

    Current date: {{ $now.format('YYYY-MM-DD') }}

    You have access to the following tools:
    - VirusTotal search for file/URL/IP reputation
    - AbuseIPDB for IP reputation
    - Neo4j query for historical alert correlation

    When analyzing, consider:
    1. Alert severity and rule context (MITRE ATT&CK techniques)
    2. IOC reputation (malicious, suspicious, clean)
    3. Historical correlation (related alerts, attack patterns)
    4. False positive indicators (internal scanning, known tools)
    5. Recommended containment and remediation actions

    Output MUST be valid JSON matching the structured output schema. Do not include markdown formatting.
  maxIterations: 25
  returnIntermediateSteps: false
  passthroughBinaryImages: false
  passthroughBinaryPdfs: false
  enableStreaming: false
```

### Sub-nodes to Connect (via AI connections):

#### Model: OpenAI Chat Model
- Type: @n8n/n8n-nodes-langchain.lmChatOpenAi
- model: gpt-5-mini (via resource locator)
- responsesApiEnabled: true
- options: temperature: 0.3, maxTokens: 4000, topP: 1

#### Memory: Simple Memory
- Type: @n8n/n8n-nodes-langchain.memoryBufferWindow
- sessionIdType: "fromInput"
- contextWindowLength: 50

#### Output Parser: Structured Output Parser
- Type: @n8n/n8n-nodes-langchain.outputParserStructured
- schemaType: "manual"
- inputSchema: (see JSON schema below)
- autoFix: true
- customizeRetryPrompt: false

#### Tool 1: VirusTotal Search Tool
- Type: n8n-nodes-base.httpRequestTool
- method: POST
- url: https://www.virustotal.com/api/v3/intelligence/search
- authentication: predefinedCredentialType
- nodeCredentialType: virustotalApi
- sendBody: true, contentType: json, specifyBody: json
- jsonBody:
  ```json
  {
    "query": "={{ $fromAI('query', 'VirusTotal search query (e.g., hash:abc123 or ip:1.2.3.4 or domain:example.com)', 'string') }}",
    "limit": 5
  }
  ```
- options: response.fullResponse: false, neverError: true, responseFormat: json

#### Tool 2: AbuseIPDB Check Tool
- Type: n8n-nodes-base.httpRequestTool
- method: GET
- url: https://api.abuseipdb.com/api/v2/check
- authentication: predefinedCredentialType
- nodeCredentialType: abuseipdbApi
- sendQuery: true, specifyQuery: json
- jsonQuery:
  ```json
  {
    "ipAddress": "={{ $fromAI('ipAddress', 'IP address to check reputation for', 'string') }}",
    "maxAgeInDays": 30,
    "verbose": true
  }
  ```
- options: response.fullResponse: false, neverError: true, responseFormat: json

#### Tool 3: Neo4j Query Tool
- Type: n8n-nodes-base.httpRequestTool
- method: POST
- url: http://localhost:7474/db/neo4j/tx/commit
- authentication: genericCredentialType
- genericAuthType: httpBasicAuth
- sendBody: true, contentType: json, specifyBody: json
- jsonBody:
  ```json
  {
    "statements": [{
      "statement": "MATCH (a:Alert)-[:HAS_IOC]->(ioc) WHERE ioc.value IN $iocs AND a.id <> $alert_id WITH a, collect(DISTINCT ioc.value) AS shared_iocs MATCH (a)-[:USES_TECHNIQUE]->(m:MITRE) RETURN a.id AS alert_id, a.timestamp AS timestamp, a.rule_id AS rule_id, a.level AS level, shared_iocs, collect(DISTINCT m.id) AS mitre_techniques ORDER BY size(shared_iocs) DESC LIMIT 10",
      "parameters": {
        "alert_id": "={{ $fromAI('alertId', 'The current alert ID to exclude from results', 'string') }}",
        "iocs": "={{ $fromAI('iocs', 'Array of IOCs (IPs, domains, hashes) to search for correlations', 'json') }}"
      }
    }]
  }
  ```
- options: response.fullResponse: false, neverError: true, responseFormat: json

---

## 2. Structured Output Parser Schema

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

## 3. ERROR HANDLING - All Network Nodes

Apply to each node: **VirusTotal Enrichment**, **AbuseIPDB Enrichment**, **Neo4j Correlation**, **Execute Neo4j Query**, **Slack - High Risk Alert**, **Store Report**, **AI Investigation**

Settings:
```
retryOnFail: true
maxTries: 3 (2 for AI Investigation)
waitBetweenTries: 5000 (10000 for AI Investigation)
onError: "continueErrorOutput"
```

**Store Report** additionally:
```
alwaysOutputData: true
```

---

## 4. NEO4J CORRELATION NODE - FIX URL & AUTH

Parameters:
```
method: POST
url: http://localhost:7474/db/neo4j/tx/commit
authentication: genericCredentialType
genericAuthType: httpBasicAuth
sendBody: true
contentType: json
specifyBody: json
jsonBody:
{
  "statements": [{
    "statement": "MATCH (a:Alert)-[:HAS_IOC]->(ioc) WHERE ioc.value IN $iocs AND a.id <> $alert_id WITH a, collect(DISTINCT ioc.value) AS shared_iocs MATCH (a)-[:USES_TECHNIQUE]->(m:MITRE) RETURN a.id AS alert_id, a.timestamp AS timestamp, a.rule_id AS rule_id, a.level AS level, shared_iocs, collect(DISTINCT m.id) AS mitre_techniques ORDER BY size(shared_iocs) DESC LIMIT 10",
    "parameters": {
      "alert_id": "={{ $json.id }}",
      "iocs": "={{ $json.iocs.ips.concat($json.iocs.domains).concat($json.iocs.hashes) }}"
    }
  }]
}
options:
  response:
    fullResponse: true
    neverError: false
    responseFormat: json
```

---

## 5. ADD RESPOND TO WEBHOOK NODES

### Respond to Webhook - Success
- Type: n8n-nodes-base.respondToWebhook
- respondWith: json
- responseBody:
  ```json
  {
    "status": "accepted",
    "message": "Alert processed successfully",
    "report_id": "={{ $json.report_id }}",
    "risk_level": "={{ $json.risk_level }}"
  }
  ```
- options: responseCode: 200, enableStreaming: false
- Connect FROM: Store Report (main[0])

### Respond to Webhook - Error
- Type: n8n-nodes-base.respondToWebhook
- respondWith: json
- responseBody:
  ```json
  {
    "status": "error",
    "message": "Alert processing failed",
    "error": "={{ $json.message }}",
    "node": "={{ $json.node }}"
  }
  ```
- options: responseCode: 500, enableStreaming: false
- Connect FROM: Error Handler (main[0])

---

## 6. FIX IF NODES - ADD = PREFIX TO EXPRESSIONS

### Has IOCs? Node
Conditions need:
- value1: "={{ $json.ioc_count }}" (add = prefix)
- operation: "larger"
- value2: 0

### High/Critical Risk? Node
Conditions need:
- value1: "={{ $json.investigation.risk_level }}" (add = prefix)
- operation: "equal"
- value2: "Critical"
- value1: "={{ $json.investigation.risk_level }}" (add = prefix)
- operation: "equal"
- value2: "High"
- combinator: "or"

---

## 7. WIRE ERROR OUTPUTS

For each node with onError: "continueErrorOutput", connect error output (main[1]) to Error Handler:
- VirusTotal Enrichment -> Error Handler
- AbuseIPDB Enrichment -> Error Handler
- Neo4j Correlation -> Error Handler
- Execute Neo4j Query -> Error Handler
- Slack - High Risk Alert -> Error Handler
- Store Report -> Error Handler
- AI Investigation -> Error Handler

---

## 8. CREDENTIALS TO CONFIGURE (in n8n Credentials)

1. **VirusTotal API** - predefinedCredentialType: "virustotalApi"
2. **AbuseIPDB API** - predefinedCredentialType: "abuseipdbApi"
3. **Neo4j Basic Auth** - httpBasicAuth (username/password)
4. **Slack Webhook** - httpHeaderAuth or slackApi
5. **SIEM API** - httpHeaderAuth or httpBearerAuth
6. **OpenAI API** - openAiApi (for lmChatOpenAi)

---

## 9. NODES TO REPLACE WITH NATIVE (Optional Optimization)

| Code Node | Native Replacement |
|-----------|-------------------|
| Normalize & Deduplicate | Remove Duplicates (operation: removeItemsSeenInPreviousExecutions) + Edit Fields (Set) |
| Extract IOCs | Keep Code (complex regex) |
| Merge Threat Intel | Merge (combineByFields) |
| Parse AI Output & Risk Score | Remove (handled by Structured Output Parser) |
| Generate Report | Edit Fields (Set) |
| Generate Report (Low/Med) | Edit Fields (Set) |
| No IOCs Report | Edit Fields (Set) |

---

## 10. VALIDATION CHECKLIST

After applying all fixes:
- [ ] Run validate_workflow - fix all errors
- [ ] Run n8n_get_workflow - verify connections object
- [ ] Test with n8n_test_workflow using sample Wazuh payload
- [ ] Configure all credentials in n8n
- [ ] Assign Error Workflow in UI (Workflow Settings -> Error Workflow)
- [ ] Activate workflow

---

## SAMPLE WAZUH PAYLOAD FOR TESTING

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