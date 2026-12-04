import {
  workflow,
  node,
  trigger,
  languageModel,
  memory,
  tool,
  outputParser,
  expr,
  fromAi,
} from '@n8n/workflow-sdk';

// ============================================================================
// SENTRYAI SOC ALERT PROCESSING WORKFLOW
// ============================================================================

// --- 1. Webhook - Alert Ingestion ---
const webhook = node({
  name: 'Webhook - Alert Ingestion',
  type: 'n8n-nodes-base.webhook',
  typeVersion: 2.1,
  position: [240, 300],
  parameters: {
    httpMethod: 'POST',
    path: 'wazuh/alert',
    responseMode: 'responseNode',
    authentication: 'none',
  },
});

// --- 2. Extract IOCs - Code Node ---
const extractIOCs = node({
  name: 'Extract IOCs',
  type: 'n8n-nodes-base.code',
  typeVersion: 2,
  position: [480, 300],
  parameters: {
    mode: 'runOnceForAllItems',
    jsCode: `// Extract IOCs from Wazuh alert
const alert = $json;

// Regex patterns for IOC extraction
const ipRegex = /\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b/g;
const domainRegex = /\\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}\\b/g;
const hashRegex = /\\b[a-fA-F0-9]{32,64}\\b/g;

// Extract from full_log and data fields
const fullLog = alert.full_log || '';
const dataStr = JSON.stringify(alert.data || '');

// Combine all text sources
const allText = fullLog + ' ' + dataStr;

// Extract IPs (exclude private/internal IPs if needed)
const ips = [...new Set(allText.match(ipRegex) || [])]
  .filter(ip => !ip.startsWith('10.') && !ip.startsWith('192.168.') && !ip.startsWith('172.16.') && !ip.startsWith('127.'));

// Extract domains
const domains = [...new Set(allText.match(domainRegex) || [])]
  .filter(d => !d.endsWith('.local') && !d.endsWith('.internal') && !d.includes('amazonaws.com'));

// Extract hashes (MD5=32, SHA1=40, SHA256=64)
const hashes = [...new Set(allText.match(hashRegex) || [])]
  .filter(h => [32, 40, 64].includes(h.length));

// Build result
const result = {
  ...alert,
  iocs: {
    ips,
    domains,
    hashes,
  },
  ioc_count: ips.length + domains.length + hashes.length,
  alert_id: alert.id,
};

return [result];`,
  },
});

// --- 3a. Remove Duplicates ---
const removeDuplicates = node({
  name: 'Remove Duplicates',
  type: 'n8n-nodes-base.removeDuplicates',
  typeVersion: 2,
  position: [720, 200],
  parameters: {
    operation: 'removeItemsSeenInPreviousExecutions',
    key: 'alert_id',
    options: {
      reset: false,
    },
  },
});

// --- 3b. Normalize Fields (Edit Fields) ---
const normalizeFields = node({
  name: 'Normalize Fields',
  type: 'n8n-nodes-base.set',
  typeVersion: 3.5,
  position: [720, 400],
  parameters: {
    mode: 'manual',
    fields: {
      values: [
        { name: 'alert_id', value: '={{ $json.alert_id }}', type: 'string' },
        { name: 'timestamp', value: '={{ $json.timestamp }}', type: 'string' },
        { name: 'rule_id', value: '={{ $json.rule?.id }}', type: 'string' },
        { name: 'rule_level', value: '={{ $json.rule?.level }}', type: 'number' },
        { name: 'rule_description', value: '={{ $json.rule?.description }}', type: 'string' },
        { name: 'mitre_technique', value: '={{ $json.rule?.mitre?.id }}', type: 'string' },
        { name: 'agent_id', value: '={{ $json.agent?.id }}', type: 'string' },
        { name: 'agent_name', value: '={{ $json.agent?.name }}', type: 'string' },
        { name: 'agent_ip', value: '={{ $json.agent?.ip }}', type: 'string' },
        { name: 'srcip', value: '={{ $json.data?.srcip }}', type: 'string' },
        { name: 'user', value: '={{ $json.data?.user }}', type: 'string' },
        { name: 'full_log', value: '={{ $json.full_log }}', type: 'string' },
        { name: 'iocs', value: '={{ $json.iocs }}', type: 'json' },
        { name: 'ioc_count', value: '={{ $json.ioc_count }}', type: 'number' },
      ],
      options: {},
    },
  },
});

// --- 4. VirusTotal Enrichment ---
const virusTotal = node({
  name: 'VirusTotal Enrichment',
  type: 'n8n-nodes-base.httpRequest',
  typeVersion: 4.5,
  position: [960, 100],
  parameters: {
    method: 'POST',
    url: 'https://www.virustotal.com/api/v3/intelligence/search',
    authentication: 'predefinedCredentialType',
    nodeCredentialType: 'virustotalApi',
    sendBody: true,
    contentType: 'json',
    specifyBody: 'json',
    jsonBody: {
      query: '={{ $json.iocs.hashes.join(" OR ") || $json.iocs.ips.join(" OR ") || $json.iocs.domains.join(" OR ") }}',
      limit: 10,
    },
    options: {
      retryOnFail: true,
      maxTries: 3,
      waitBetweenTries: 5000,
      onError: 'continueErrorOutput',
    },
  },
});

// --- 5. AbuseIPDB Enrichment ---
const abuseIPDB = node({
  name: 'AbuseIPDB Enrichment',
  type: 'n8n-nodes-base.httpRequest',
  typeVersion: 4.5,
  position: [960, 300],
  parameters: {
    method: 'GET',
    url: 'https://api.abuseipdb.com/api/v2/check',
    authentication: 'predefinedCredentialType',
    nodeCredentialType: 'abuseipdbApi',
    sendQuery: true,
    specifyQuery: 'json',
    jsonQuery: {
      ipAddress: '={{ $json.iocs.ips[0] || "" }}',
      maxAgeInDays: 30,
      verbose: true,
    },
    options: {
      retryOnFail: true,
      maxTries: 3,
      waitBetweenTries: 5000,
      onError: 'continueErrorOutput',
    },
  },
});

// --- 6. Neo4j Correlation ---
const neo4jCorrelation = node({
  name: 'Neo4j Correlation',
  type: 'n8n-nodes-base.httpRequest',
  typeVersion: 4.5,
  position: [960, 500],
  parameters: {
    method: 'POST',
    url: 'http://neo4j:7474/db/neo4j/tx/commit',
    authentication: 'genericCredentialType',
    genericAuthType: 'httpBasicAuth',
    sendBody: true,
    contentType: 'json',
    specifyBody: 'json',
    jsonBody: {
      statements: [
        {
          statement: `MATCH (a:Alert)-[:HAS_IOC]->(ioc)
WHERE ioc.value IN $iocs AND a.id <> $alert_id
WITH a, collect(DISTINCT ioc.value) AS shared_iocs
MATCH (a)-[:USES_TECHNIQUE]->(m:MITRE)
RETURN a.id AS alert_id, a.timestamp AS timestamp, a.rule_id AS rule_id, a.level AS level,
       shared_iocs, collect(DISTINCT m.id) AS mitre_techniques
ORDER BY size(shared_iocs) DESC LIMIT 10`,
          parameters: {
            alert_id: '={{ $json.alert_id }}',
            iocs: '={{ $json.iocs.ips.concat($json.iocs.domains).concat($json.iocs.hashes) }}',
          },
        },
      ],
    },
    options: {
      retryOnFail: true,
      maxTries: 3,
      waitBetweenTries: 5000,
      onError: 'continueErrorOutput',
      response: {
        fullResponse: true,
        responseFormat: 'json',
      },
    },
  },
});

// --- 7. Merge Threat Intel ---
const mergeThreatIntel = node({
  name: 'Merge Threat Intel',
  type: 'n8n-nodes-base.merge',
  typeVersion: 3.2,
  position: [1200, 300],
  parameters: {
    mode: 'combineByFields',
    options: {
      fieldToMatch: 'alert_id',
      keepOnlyCommon: false,
    },
  },
});

// --- 8. AI Investigation Agent (with subnodes) ---
const aiInvestigation = node({
  name: 'AI Investigation Agent',
  type: '@n8n/n8n-nodes-langchain.agent',
  typeVersion: 3.1,
  position: [1440, 300],
  parameters: {
    promptType: 'define',
    text: 'Investigate this security alert and provide a structured analysis. Alert: {{ JSON.stringify($json) }}',
    hasOutputParser: true,
    options: {
      systemMessage: `You are a Senior SOC Analyst investigating security alerts from Wazuh. Your job is to analyze the alert, enrich it with threat intelligence, correlate with historical data, and provide a structured investigation report.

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

Output MUST be valid JSON matching the structured output schema. Do not include markdown formatting.`,
      maxIterations: 25,
      returnIntermediateSteps: false,
      passthroughBinaryImages: false,
      passthroughBinaryPdfs: false,
      enableStreaming: false,
    },
  },
  subnodes: {
    model: languageModel({
      name: 'OpenAI Chat Model',
      type: '@n8n/n8n-nodes-langchain.lmChatOpenAi',
      typeVersion: 1.3,
      parameters: {
        model: {
          mode: 'list',
          value: 'gpt-5-mini',
        },
        options: {
          temperature: 0.3,
          maxTokens: 4000,
          topP: 1,
          responsesApiEnabled: true,
        },
      },
    }),
    memory: memory({
      name: 'Simple Memory',
      type: '@n8n/n8n-nodes-langchain.memoryBufferWindow',
      typeVersion: 1.4,
      parameters: {
        sessionIdType: 'fromInput',
        contextWindowLength: 50,
      },
    }),
    outputParser: outputParser({
      name: 'Structured Output Parser',
      type: '@n8n/n8n-nodes-langchain.outputParserStructured',
      typeVersion: 1.3,
      parameters: {
        schemaType: 'manual',
        inputSchema: JSON.stringify({
          type: 'object',
          properties: {
            summary: { type: 'string', description: 'Executive summary of the investigation' },
            findings: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  type: { type: 'string', enum: ['Malware', 'Phishing', 'Exploitation', 'Reconnaissance', 'Lateral Movement', 'Data Exfiltration', 'Policy Violation', 'False Positive', 'Other'] },
                  description: { type: 'string' },
                  evidence: { type: 'string' },
                  confidence: { type: 'string', enum: ['High', 'Medium', 'Low'] },
                },
                required: ['type', 'description', 'evidence', 'confidence'],
              },
            },
            mitre_mapping: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  technique_id: { type: 'string' },
                  technique_name: { type: 'string' },
                  tactic: { type: 'string' },
                },
                required: ['technique_id', 'technique_name', 'tactic'],
              },
            },
            risk_score: { type: 'integer', minimum: 0, maximum: 100 },
            risk_level: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low'] },
            recommended_actions: { type: 'array', items: { type: 'string' } },
            uncertainty_notes: { type: 'string' },
          },
          required: ['summary', 'findings', 'mitre_mapping', 'risk_score', 'risk_level', 'recommended_actions', 'uncertainty_notes'],
        }, null, 2),
        autoFix: true,
        customizeRetryPrompt: false,
      },
    }),
    tools: [
      tool({
        name: 'VirusTotal Search',
        type: 'n8n-nodes-base.httpRequestTool',
        typeVersion: 4.5,
        parameters: {
          method: 'POST',
          url: 'https://www.virustotal.com/api/v3/intelligence/search',
          authentication: 'predefinedCredentialType',
          nodeCredentialType: 'virustotalApi',
          sendBody: true,
          contentType: 'json',
          specifyBody: 'json',
          jsonBody: {
            query: fromAi('query', 'VirusTotal search query (e.g., hash:abc123 or ip:1.2.3.4 or domain:example.com)', 'string'),
            limit: 5,
          },
          options: {
            response: {
              fullResponse: false,
              neverError: true,
              responseFormat: 'json',
            },
          },
        },
      }),
      tool({
        name: 'AbuseIPDB Check',
        type: 'n8n-nodes-base.httpRequestTool',
        typeVersion: 4.5,
        parameters: {
          method: 'GET',
          url: 'https://api.abuseipdb.com/api/v2/check',
          authentication: 'predefinedCredentialType',
          nodeCredentialType: 'abuseipdbApi',
          sendQuery: true,
          specifyQuery: 'json',
          jsonQuery: {
            ipAddress: fromAi('ipAddress', 'IP address to check reputation for', 'string'),
            maxAgeInDays: 30,
            verbose: true,
          },
          options: {
            response: {
              fullResponse: false,
              neverError: true,
              responseFormat: 'json',
            },
          },
        },
      }),
      tool({
        name: 'Neo4j Query',
        type: 'n8n-nodes-base.httpRequestTool',
        typeVersion: 4.5,
        parameters: {
          method: 'POST',
          url: 'http://neo4j:7474/db/neo4j/tx/commit',
          authentication: 'genericCredentialType',
          genericAuthType: 'httpBasicAuth',
          sendBody: true,
          contentType: 'json',
          specifyBody: 'json',
          jsonBody: {
            statements: [
              {
                statement: `MATCH (a:Alert)-[:HAS_IOC]->(ioc)
WHERE ioc.value IN $iocs AND a.id <> $alert_id
WITH a, collect(DISTINCT ioc.value) AS shared_iocs
MATCH (a)-[:USES_TECHNIQUE]->(m:MITRE)
RETURN a.id AS alert_id, a.timestamp AS timestamp, a.rule_id AS rule_id, a.level AS level,
       shared_iocs, collect(DISTINCT m.id) AS mitre_techniques
ORDER BY size(shared_iocs) DESC LIMIT 10`,
                parameters: {
                  alert_id: fromAi('alertId', 'The current alert ID to exclude from results', 'string'),
                  iocs: fromAi('iocs', 'Array of IOCs (IPs, domains, hashes) to search for correlations', 'json'),
                },
              },
            ],
          },
          options: {
            response: {
              fullResponse: false,
              neverError: true,
              responseFormat: 'json',
            },
          },
        },
      }),
    ],
  },
});

// Configure error handling for AI Investigation Agent
aiInvestigation.parameters.options = {
  ...aiInvestigation.parameters.options,
  retryOnFail: true,
  maxTries: 2,
  waitBetweenTries: 10000,
  onError: 'continueErrorOutput',
};

// --- 9. Has IOCs? (IF Node) ---
const hasIOCs = node({
  name: 'Has IOCs?',
  type: 'n8n-nodes-base.if',
  typeVersion: 2.3,
  position: [1680, 150],
  parameters: {
    conditions: {
      string: [
        {
          value1: '={{ $json.ioc_count }}',
          operation: 'larger',
          value2: 0,
        },
      ],
    },
  },
});

// --- 10. High/Critical Risk? (IF Node) ---
const highCriticalRisk = node({
  name: 'High/Critical Risk?',
  type: 'n8n-nodes-base.if',
  typeVersion: 2.3,
  position: [1680, 350],
  parameters: {
    conditions: {
      string: [
        {
          value1: '={{ $json.output?.risk_level || $json.risk_level }}',
          operation: 'equal',
          value2: 'Critical',
        },
        {
          value1: '={{ $json.output?.risk_level || $json.risk_level }}',
          operation: 'equal',
          value2: 'High',
        },
      ],
      combinator: 'or',
    },
  },
});

// --- 11. Generate Report - High/Critical ---
const generateReportHigh = node({
  name: 'Generate Report - High/Critical',
  type: 'n8n-nodes-base.set',
  typeVersion: 3.5,
  position: [1920, 150],
  parameters: {
    mode: 'manual',
    fields: {
      values: [
        { name: 'report_id', value: '={{ $json.alert_id || $json.id }}', type: 'string' },
        { name: 'timestamp', value: '={{ $now.toISO() }}', type: 'string' },
        { name: 'risk_level', value: '={{ $json.output?.risk_level || $json.risk_level }}', type: 'string' },
        { name: 'risk_score', value: '={{ $json.output?.risk_score || $json.risk_score }}', type: 'number' },
        { name: 'summary', value: '={{ $json.output?.summary || $json.summary }}', type: 'string' },
        { name: 'findings', value: '={{ $json.output?.findings || $json.findings }}', type: 'json' },
        { name: 'mitre_mapping', value: '={{ $json.output?.mitre_mapping || $json.mitre_mapping }}', type: 'json' },
        { name: 'recommended_actions', value: '={{ $json.output?.recommended_actions || $json.recommended_actions }}', type: 'json' },
        { name: 'uncertainty_notes', value: '={{ $json.output?.uncertainty_notes || $json.uncertainty_notes }}', type: 'string' },
        { name: 'escalated', value: true, type: 'boolean' },
        { name: 'source_alert', value: '={{ $json }}', type: 'json' },
      ],
      options: {},
    },
  },
});

// --- 12. Generate Report - Low/Medium ---
const generateReportLow = node({
  name: 'Generate Report - Low/Medium',
  type: 'n8n-nodes-base.set',
  typeVersion: 3.5,
  position: [1920, 350],
  parameters: {
    mode: 'manual',
    fields: {
      values: [
        { name: 'report_id', value: '={{ $json.alert_id || $json.id }}', type: 'string' },
        { name: 'timestamp', value: '={{ $now.toISO() }}', type: 'string' },
        { name: 'risk_level', value: '={{ $json.output?.risk_level || $json.risk_level }}', type: 'string' },
        { name: 'risk_score', value: '={{ $json.output?.risk_score || $json.risk_score }}', type: 'number' },
        { name: 'summary', value: '={{ $json.output?.summary || $json.summary }}', type: 'string' },
        { name: 'findings', value: '={{ $json.output?.findings || $json.findings }}', type: 'json' },
        { name: 'mitre_mapping', value: '={{ $json.output?.mitre_mapping || $json.mitre_mapping }}', type: 'json' },
        { name: 'recommended_actions', value: '={{ $json.output?.recommended_actions || $json.recommended_actions }}', type: 'json' },
        { name: 'uncertainty_notes', value: '={{ $json.output?.uncertainty_notes || $json.uncertainty_notes }}', type: 'string' },
        { name: 'escalated', value: false, type: 'boolean' },
        { name: 'source_alert', value: '={{ $json }}', type: 'json' },
      ],
      options: {},
    },
  },
});

// --- 13. Generate Report - No IOCs ---
const generateReportNoIOCs = node({
  name: 'Generate Report - No IOCs',
  type: 'n8n-nodes-base.set',
  typeVersion: 3.5,
  position: [1920, 550],
  parameters: {
    mode: 'manual',
    fields: {
      values: [
        { name: 'report_id', value: '={{ $json.alert_id || $json.id }}', type: 'string' },
        { name: 'timestamp', value: '={{ $now.toISO() }}', type: 'string' },
        { name: 'risk_level', value: 'Low', type: 'string' },
        { name: 'risk_score', value: 10, type: 'number' },
        { name: 'summary', value: 'Alert processed but no IOCs found for enrichment. Manual review recommended.', type: 'string' },
        { name: 'findings', value: [{ type: 'Policy Violation', description: 'Alert triggered but no extractable IOCs', evidence: 'No IPs, domains, or hashes found in alert', confidence: 'Low' }], type: 'json' },
        { name: 'mitre_mapping', value: [], type: 'json' },
        { name: 'recommended_actions', value: ['Review alert manually', 'Check if alert rule needs tuning'], type: 'json' },
        { name: 'uncertainty_notes', value: 'No IOCs extracted - limited investigation possible', type: 'string' },
        { name: 'escalated', value: false, type: 'boolean' },
        { name: 'source_alert', value: '={{ $json }}', type: 'json' },
      ],
      options: {},
    },
  },
});

// --- 14. Slack - High Risk Alert ---
const slackAlert = node({
  name: 'Slack - High Risk Alert',
  type: 'n8n-nodes-base.httpRequest',
  typeVersion: 4.5,
  position: [2160, 100],
  parameters: {
    method: 'POST',
    url: '={{ $credentials.webhookUrl }}',
    authentication: 'none',
    sendBody: true,
    contentType: 'json',
    specifyBody: 'json',
    jsonBody: {
      text: '*🚨 HIGH/CRITICAL RISK ALERT*',
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: '🚨 HIGH/CRITICAL RISK ALERT', emoji: true },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: '*Alert ID:*\n{{ $json.report_id }}' },
            { type: 'mrkdwn', text: '*Risk Level:*\n{{ $json.risk_level }}' },
            { type: 'mrkdwn', text: '*Risk Score:*\n{{ $json.risk_score }}/100' },
            { type: 'mrkdwn', text: '*Rule:*\n{{ $json.source_alert.rule_description }}' },
          ],
        },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: '*Summary:*\n{{ $json.summary }}' },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: '*Agent:*\n{{ $json.source_alert.agent_name }} ({{ $json.source_alert.agent_ip }})' },
            { type: 'mrkdwn', text: '*Source IP:*\n{{ $json.source_alert.srcip }}' },
          ],
        },
        {
          type: 'context',
          elements: [{ type: 'mrkdwn', text: 'SentraAI SOC Automation | {{ $now.format("YYYY-MM-DD HH:mm:ss") }}' }],
        },
      ],
    },
    options: {
      retryOnFail: true,
      maxTries: 3,
      waitBetweenTries: 5000,
      onError: 'continueErrorOutput',
    },
  },
});

// --- 15. Store Report ---
const storeReport = node({
  name: 'Store Report',
  type: 'n8n-nodes-base.httpRequest',
  typeVersion: 4.5,
  position: [2160, 300],
  parameters: {
    method: 'POST',
    url: 'https://your-siem-api.example.com/api/reports',
    authentication: 'predefinedCredentialType',
    nodeCredentialType: 'siemApi',
    sendBody: true,
    contentType: 'json',
    specifyBody: 'json',
    jsonBody: '={{ $json }}',
    options: {
      retryOnFail: true,
      maxTries: 3,
      waitBetweenTries: 5000,
      onError: 'continueErrorOutput',
      alwaysOutputData: true,
    },
  },
});

// --- 16. Respond to Webhook - Success ---
const respondSuccess = node({
  name: 'Respond to Webhook - Success',
  type: 'n8n-nodes-base.respondToWebhook',
  typeVersion: 1.5,
  position: [2400, 300],
  parameters: {
    respondWith: 'json',
    responseBody: {
      status: 'accepted',
      message: 'Alert processed successfully',
      report_id: '={{ $json.report_id }}',
      risk_level: '={{ $json.risk_level }}',
    },
    options: {
      responseCode: 200,
      enableStreaming: false,
    },
  },
});

// --- 17. Respond to Webhook - Error ---
const respondError = node({
  name: 'Respond to Webhook - Error',
  type: 'n8n-nodes-base.respondToWebhook',
  typeVersion: 1.5,
  position: [2400, 500],
  parameters: {
    respondWith: 'json',
    responseBody: {
      status: 'error',
      message: 'Alert processing failed',
      error: '={{ $json.message || $json.error?.message || "Unknown error" }}',
      node: '={{ $json.node || $json.error?.node || "Unknown node" }}',
    },
    options: {
      responseCode: 500,
      enableStreaming: false,
    },
  },
});

// --- 18. Error Handler ---
const errorHandler = node({
  name: 'Error Handler',
  type: 'n8n-nodes-base.code',
  typeVersion: 2,
  position: [2160, 500],
  parameters: {
    mode: 'runOnceForAllItems',
    jsCode: `// Collect all errors from error outputs
const errors = $input.all();
const errorMessages = errors.map(item => {
  const json = item.json;
  return {
    node: json.node || json.error?.node || 'Unknown',
    message: json.message || json.error?.message || JSON.stringify(json),
    timestamp: new Date().toISOString(),
  };
});

return [{
  error: true,
  message: errorMessages.map(e => \`[\${e.node}] \${e.message}\`).join('; '),
  node: errorMessages[0]?.node || 'Multiple',
  details: errorMessages,
}];`,
  },
});

// ============================================================================
// BUILD WORKFLOW WITH CONNECTIONS
// ============================================================================

export default workflow('WIP8Wr5ZU8saSmws', 'SentraAI SOC Alert Processing')
  .add(webhook)
  .to(extractIOCs)
  .to(removeDuplicates)
  .to(normalizeFields)
  // Branch to three enrichment nodes in parallel
  .to(virusTotal)
  .to(abuseIPDB)
  .to(neo4jCorrelation)
  // All three merge into Merge Threat Intel
  .to(mergeThreatIntel, { from: [virusTotal, abuseIPDB, neo4jCorrelation] })
  .to(aiInvestigation)
  .to(hasIOCs)
  // hasIOCs true -> highCriticalRisk, false -> generateReportNoIOCs
  .to(highCriticalRisk, { from: hasIOCs, output: 'true' })
  .to(generateReportNoIOCs, { from: hasIOCs, output: 'false' })
  // highCriticalRisk true -> generateReportHigh -> slackAlert -> storeReport
  // highCriticalRisk false -> generateReportLow -> storeReport
  .to(generateReportHigh, { from: highCriticalRisk, output: 'true' })
  .to(generateReportLow, { from: highCriticalRisk, output: 'false' })
  .to(slackAlert, { from: generateReportHigh })
  .to(storeReport, { from: [generateReportHigh, generateReportLow, generateReportNoIOCs] })
  .to(respondSuccess)
  // Error handling: all network nodes' error outputs -> errorHandler -> respondError
  .to(errorHandler, {
    from: [
      { node: virusTotal, output: 'error' },
      { node: abuseIPDB, output: 'error' },
      { node: neo4jCorrelation, output: 'error' },
      { node: aiInvestigation, output: 'error' },
      { node: slackAlert, output: 'error' },
      { node: storeReport, output: 'error' },
    ]
  })
  .to(respondError);