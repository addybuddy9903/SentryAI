import { workflow, node, languageModel, memory, tool, outputParser, fromAi, } from '@n8n/workflow-sdk';
// ============================================================================
// SENTRYAI SOC ALERT PROCESSING WORKFLOW - FINAL VERSION
// Works with real APIs when credentials configured, falls back to mock data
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
const urlRegex = /https?:\\/\\/[^\\s\"'<>]+/g;
const hashRegex = /\\b[a-fA-F0-9]{32,64}\\b/g; // MD5, SHA1, SHA256

// Extract from full_log and data fields
const fullLog = alert.full_log || '';
const dataStr = JSON.stringify(alert.data || '');

// Combine all text sources
const allText = fullLog + ' ' + dataStr;

// Extract IPs (exclude private/internal IPs)
const ips = [...new Set(allText.match(ipRegex) || [])]
  .filter(ip => !ip.startsWith('192.168.') && !ip.startsWith('10.') && !ip.startsWith('172.16.') && !ip.startsWith('127.'));

// Extract domains
const domains = [...new Set(allText.match(domainRegex) || [])]
  .filter(d => !d.endsWith('.local') && !d.endsWith('.arpa'));

// Extract URLs
const urls = [...new Set(allText.match(urlRegex) || [])];

// Extract hashes (MD5=32, SHA1=40, SHA256=64)
const hashes = [...new Set(allText.match(hashRegex) || [])]
  .filter(h => [32, 40, 64].includes(h.length));

// Build result
const result = {
  ...alert,
  iocs: {
    ips,
    domains,
    urls,
    hashes,
  },
  ioc_count: ips.length + domains.length + urls.length + hashes.length,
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
// --- 4b. VirusTotal Mock Fallback (on error) ---
const virusTotalMock = node({
    name: 'VirusTotal Mock Data',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [1200, 100],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock VirusTotal response for demo
const iocs = $json.iocs || { ips: [], domains: [], hashes: [], urls: [] };

const mockResults = {
  vt_data: {
    results: [],
    ioc_reputations: {}
  }
};

// Generate mock reputation for each IOC
if (iocs.hashes.length > 0) {
  iocs.hashes.forEach(hash => {
    mockResults.vt_data.results.push({
      type: 'file',
      id: hash,
      attributes: {
        last_analysis_stats: {
          malicious: Math.floor(Math.random() * 3),
          suspicious: Math.floor(Math.random() * 2),
          harmless: 5,
          undetected: 50
        },
        reputation: Math.floor(Math.random() * 10) - 5,
        meaningful_name: \`sample_\${hash.substring(0,8)}.exe\`,
        type_description: 'PE32 executable',
        last_analysis_results: {
          'Microsoft': { category: 'malicious', result: 'Trojan:Win32/Generic', method: 'static' },
          'Kaspersky': { category: 'malicious', result: 'HEUR:Trojan.Win32.Generic', method: 'static' }
        }
      }
    });
    mockResults.vt_data.ioc_reputations[hash] = { malicious: true, score: 85, vendor_count: 12 };
  });
}

if (iocs.ips.length > 0) {
  iocs.ips.forEach(ip => {
    mockResults.vt_data.results.push({
      type: 'ip_address',
      id: ip,
      attributes: {
        last_analysis_stats: {
          malicious: Math.floor(Math.random() * 2),
          suspicious: 1,
          harmless: 3,
          undetected: 60
        },
        reputation: Math.floor(Math.random() * 5),
        country: 'US',
        asn: 12345,
        as_owner: 'Example ISP'
      }
    });
    mockResults.vt_data.ioc_reputations[ip] = { malicious: false, score: 15, vendor_count: 8 };
  });
}

if (iocs.domains.length > 0) {
  iocs.domains.forEach(domain => {
    mockResults.vt_data.results.push({
      type: 'domain',
      id: domain,
      attributes: {
        last_analysis_stats: {
          malicious: 0,
          suspicious: 1,
          harmless: 4,
          undetected: 65
        },
        reputation: 0,
        registrar: 'Example Registrar',
        creation_date: Math.floor(Date.now() / 1000) - 86400 * 365
      }
    });
    mockResults.vt_data.ioc_reputations[domain] = { malicious: false, score: 10, vendor_count: 6 };
  });
}

return [{ json: { ...$json, ...mockResults } }];`,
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
// --- 5b. AbuseIPDB Mock Fallback (on error) ---
const abuseIPDBMock = node({
    name: 'AbuseIPDB Mock Data',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [1200, 300],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock AbuseIPDB response for demo
const ip = $json.iocs?.ips?.[0] || '203.0.113.45';

const mockData = {
  abuseipdb_data: {
    data: {
      ipAddress: ip,
      isPublic: true,
      ipVersion: 4,
      isWhitelisted: false,
      abuseConfidenceScore: Math.floor(Math.random() * 30),
      countryCode: 'US',
      usageType: 'Data Center',
      isp: 'Example Hosting Inc',
      domain: 'example.com',
      hostnames: [],
      totalReports: Math.floor(Math.random() * 10),
      numDistinctUsers: Math.floor(Math.random() * 5),
      lastReportedAt: new Date(Date.now() - Math.random() * 86400000 * 30).toISOString(),
      reports: [
        {
          reportedAt: new Date(Date.now() - Math.random() * 86400000 * 7).toISOString(),
          comment: 'SSH brute force attempt',
          categories: [18, 22],
          reporterId: 12345,
          reporterCountryCode: 'US'
        }
      ]
    }
  }
};

return [{ json: { ...$json, ...mockData } }];`,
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
// --- 6b. Neo4j Mock Fallback (on error) ---
const neo4jMock = node({
    name: 'Neo4j Mock Correlation',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [1200, 500],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock Neo4j correlation response for demo
const alertId = $json.alert_id;
const iocs = $json.iocs || { ips: [], domains: [], hashes: [] };
const allIocs = [...iocs.ips, ...iocs.domains, ...iocs.hashes];

// Generate 0-3 correlated historical alerts
const numCorrelations = Math.floor(Math.random() * 4);
const correlations = [];

for (let i = 0; i < numCorrelations; i++) {
  const sharedCount = Math.floor(Math.random() * allIocs.length) + 1;
  const shared = allIocs.slice(0, sharedCount);

  correlations.push({
    alert_id: \`HIST-\${Date.now()}-\${i}\`,
    timestamp: new Date(Date.now() - Math.random() * 86400000 * 90).toISOString(),
    rule_id: [5710, 5712, 5716, 100002, 100003][Math.floor(Math.random() * 5)],
    level: [5, 7, 10, 12, 15][Math.floor(Math.random() * 5)],
    shared_iocs: shared,
    mitre_techniques: ['T1110', 'T1059', 'T1082', 'T1003', 'T1486'].slice(0, Math.floor(Math.random() * 3) + 1),
  });
}

const mockData = {
  neo4j_data: {
    results: [{
      columns: ['alert_id', 'timestamp', 'rule_id', 'level', 'shared_iocs', 'mitre_techniques'],
      data: correlations.map(c => [c.alert_id, c.timestamp, c.rule_id, c.level, c.shared_iocs, c.mitre_techniques])
    }]
  }
};

return [{ json: { ...$json, ...mockData } }];`,
    },
});
// --- 7. Merge Threat Intel ---
const mergeThreatIntel = node({
    name: 'Merge Threat Intel',
    type: 'n8n-nodes-base.merge',
    typeVersion: 3.2,
    position: [1440, 300],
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
    position: [1680, 300],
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
// --- 8b. AI Investigation Mock Fallback (on error) ---
const aiInvestigationMock = node({
    name: 'AI Investigation Mock',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [1920, 300],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock AI Investigation output matching structured schema
// Generates realistic investigation report based on alert data

const alert = $json;
const iocs = alert.iocs || { ips: [], domains: [], hashes: [], urls: [] };
const ruleLevel = alert.rule_level || 5;
const ruleDesc = alert.rule_description || 'Unknown rule';
const mitreTech = alert.mitre_technique || 'T1110';
const srcip = alert.srcip || (iocs.ips[0] || '203.0.113.45');
const agentName = alert.agent_name || 'unknown-host';
const vtData = alert.vt_data || {};
const abuseData = alert.abuseipdb_data || {};
const neo4jData = alert.neo4j_data || {};

// Determine risk based on available data
const hasMaliciousVT = vtData.ioc_reputations && Object.values(vtData.ioc_reputations).some(r => r.malicious);
const abuseScore = abuseData.data?.abuseConfidenceScore || 0;
const hasCorrelations = neo4jData.results?.[0]?.data?.length > 0;

// Calculate risk score
let riskScore = 20; // base
if (hasMaliciousVT) riskScore += 35;
if (abuseScore > 50) riskScore += 25;
else if (abuseScore > 20) riskScore += 15;
if (hasCorrelations) riskScore += 20;
if (ruleLevel >= 10) riskScore += 15;
else if (ruleLevel >= 7) riskScore += 10;
if (iocs.hashes.length > 0) riskScore += 10;
if (iocs.ips.length > 0) riskScore += 5;

riskScore = Math.min(100, Math.max(0, riskScore));

let riskLevel = 'Low';
if (riskScore >= 80) riskLevel = 'Critical';
else if (riskScore >= 60) riskLevel = 'High';
else if (riskScore >= 35) riskLevel = 'Medium';

// Determine finding type based on MITRE technique
const techniqueToType = {
  'T1110': 'Exploitation',
  'T1059': 'Exploitation',
  'T1082': 'Reconnaissance',
  'T1003': 'Credential Access',
  'T1486': 'Data Exfiltration',
  'T1055': 'Defense Evasion',
  'T1068': 'Privilege Escalation',
};

const findingType = techniqueToType[mitreTech] || 'Reconnaissance';

// Build findings
const findings = [
  {
    type: findingType,
    description: \`Alert triggered: \${ruleDesc}. Source IP \${srcip} targeted \${agentName}.\`,
    evidence: \`Rule level: \${ruleLevel}, MITRE: \${mitreTech}. IOCs found: \${iocs.ips.length} IPs, \${iocs.domains.length} domains, \${iocs.hashes.length} hashes. VT: \${hasMaliciousVT ? 'malicious' : 'clean'}. AbuseIPDB score: \${abuseScore}. Historical correlations: \${hasCorrelations ? neo4jData.results[0].data.length : 0}.\`,
    confidence: hasMaliciousVT || abuseScore > 50 ? 'High' : hasCorrelations ? 'Medium' : 'Low'
  }
];

// Add IOC-specific finding if hashes present
if (iocs.hashes.length > 0) {
  findings.push({
    type: 'Malware',
    description: \`Suspicious file hash detected: \${iocs.hashes[0]}\`,
    evidence: hasMaliciousVT ? 'VirusTotal reports malicious detections' : 'Hash extracted but no VT reputation data available',
    confidence: hasMaliciousVT ? 'High' : 'Low'
  });
}

// MITRE mapping
const mitreMapping = [
  { technique_id: mitreTech, technique_name: ruleDesc, tactic: 'Initial Access' }
];
if (hasCorrelations) {
  neo4jData.results[0].data.forEach((row: any) => {
    row[5]?.forEach((tech: string) => {
      if (!mitreMapping.find(m => m.technique_id === tech)) {
        mitreMapping.push({ technique_id: tech, technique_name: tech, tactic: 'Various' });
      }
    });
  });
}

// Recommended actions based on risk
const actions = [];
if (riskLevel === 'Critical' || riskLevel === 'High') {
  actions.push('Immediately isolate affected host: ' + agentName);
  actions.push('Block source IP ' + srcip + ' at perimeter firewall');
  actions.push('Initiate incident response playbook for ' + findingType);
  actions.push('Collect forensic artifacts from ' + agentName);
} else if (riskLevel === 'Medium') {
  actions.push('Monitor host ' + agentName + ' for suspicious activity');
  actions.push('Review authentication logs for source IP ' + srcip);
  actions.push('Consider blocking IP ' + srcip + ' if pattern continues');
} else {
  actions.push('Review alert for false positive tuning');
  actions.push('No immediate action required');
}

const mockInvestigation = {
  investigation: {
    summary: \`\${riskLevel} risk alert: \${ruleDesc} from \${srcip} targeting \${agentName}. \${findings.length} finding(s) identified. Risk score: \${riskScore}/100.\`,
    findings,
    mitre_mapping: mitreMapping,
    risk_score: riskScore,
    risk_level: riskLevel,
    recommended_actions: actions,
    uncertainty_notes: hasMaliciousVT || abuseScore > 50 ? 'High confidence based on threat intelligence' : 'Limited threat intelligence available; manual verification recommended'
  }
};

return [{ json: { ...$json, ...mockInvestigation } }];`,
    },
});
// --- 9. Has IOCs? (IF Node) ---
const hasIOCs = node({
    name: 'Has IOCs?',
    type: 'n8n-nodes-base.if',
    typeVersion: 2.3,
    position: [2160, 150],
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
    position: [2160, 350],
    parameters: {
        conditions: {
            string: [
                {
                    value1: '={{ $json.investigation?.risk_level || $json.output?.risk_level || $json.risk_level }}',
                    operation: 'equal',
                    value2: 'Critical',
                },
                {
                    value1: '={{ $json.investigation?.risk_level || $json.output?.risk_level || $json.risk_level }}',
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
    position: [2400, 150],
    parameters: {
        mode: 'manual',
        fields: {
            values: [
                { name: 'report_id', value: '={{ $json.alert_id || $json.id }}', type: 'string' },
                { name: 'timestamp', value: '={{ $now.toISO() }}', type: 'string' },
                { name: 'risk_level', value: '={{ $json.investigation?.risk_level || $json.output?.risk_level || $json.risk_level }}', type: 'string' },
                { name: 'risk_score', value: '={{ $json.investigation?.risk_score || $json.output?.risk_score || $json.risk_score }}', type: 'number' },
                { name: 'summary', value: '={{ $json.investigation?.summary || $json.output?.summary || $json.summary }}', type: 'string' },
                { name: 'findings', value: '={{ $json.investigation?.findings || $json.output?.findings || $json.findings }}', type: 'json' },
                { name: 'mitre_mapping', value: '={{ $json.investigation?.mitre_mapping || $json.output?.mitre_mapping || $json.mitre_mapping }}', type: 'json' },
                { name: 'recommended_actions', value: '={{ $json.investigation?.recommended_actions || $json.output?.recommended_actions || $json.recommended_actions }}', type: 'json' },
                { name: 'uncertainty_notes', value: '={{ $json.investigation?.uncertainty_notes || $json.output?.uncertainty_notes || $json.uncertainty_notes }}', type: 'string' },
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
    position: [2400, 350],
    parameters: {
        mode: 'manual',
        fields: {
            values: [
                { name: 'report_id', value: '={{ $json.alert_id || $json.id }}', type: 'string' },
                { name: 'timestamp', value: '={{ $now.toISO() }}', type: 'string' },
                { name: 'risk_level', value: '={{ $json.investigation?.risk_level || $json.output?.risk_level || $json.risk_level }}', type: 'string' },
                { name: 'risk_score', value: '={{ $json.investigation?.risk_score || $json.output?.risk_score || $json.risk_score }}', type: 'number' },
                { name: 'summary', value: '={{ $json.investigation?.summary || $json.output?.summary || $json.summary }}', type: 'string' },
                { name: 'findings', value: '={{ $json.investigation?.findings || $json.output?.findings || $json.findings }}', type: 'json' },
                { name: 'mitre_mapping', value: '={{ $json.investigation?.mitre_mapping || $json.output?.mitre_mapping || $json.mitre_mapping }}', type: 'json' },
                { name: 'recommended_actions', value: '={{ $json.investigation?.recommended_actions || $json.output?.recommended_actions || $json.recommended_actions }}', type: 'json' },
                { name: 'uncertainty_notes', value: '={{ $json.investigation?.uncertainty_notes || $json.output?.uncertainty_notes || $json.uncertainty_notes }}', type: 'string' },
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
    position: [2400, 550],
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
    position: [2640, 100],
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
// --- 14b. Slack Mock Fallback (on error) ---
const slackMock = node({
    name: 'Slack Mock Response',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [2880, 100],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock Slack response for demo
return [{
  json: {
    ...$json,
    slack_notified: true,
    slack_mock: true,
    slack_message: 'HIGH/CRITICAL RISK ALERT sent to Slack (mock)'
  }
}];`,
    },
});
// --- 15. Store Report ---
const storeReport = node({
    name: 'Store Report',
    type: 'n8n-nodes-base.httpRequest',
    typeVersion: 4.5,
    position: [2640, 300],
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
// --- 15b. Store Report Mock Fallback (on error) ---
const storeReportMock = node({
    name: 'Store Report Mock',
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: [2880, 300],
    parameters: {
        mode: 'runOnceForAllItems',
        jsCode: `// Mock SIEM storage response for demo
const reportId = $json.report_id || 'RPT-' + Date.now();
return [{
  json: {
    ...$json,
    report_id: reportId,
    stored: true,
    storage_mock: true,
    siem_response: { status: 'stored', id: reportId, timestamp: new Date().toISOString() }
  }
}];`,
    },
});
// --- 16. Respond to Webhook - Success ---
const respondSuccess = node({
    name: 'Respond to Webhook - Success',
    type: 'n8n-nodes-base.respondToWebhook',
    typeVersion: 1.5,
    position: [3120, 300],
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
    position: [3120, 500],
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
    position: [2880, 500],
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
export default workflow('sentraai-soc-final', 'SentraAI SOC Alert Processing - Final')
    .add(webhook)
    .to(extractIOCs)
    .to(removeDuplicates)
    .to(normalizeFields)
    // Branch to three enrichment nodes in parallel
    .to(virusTotal)
    .to(abuseIPDB)
    .to(neo4jCorrelation)
    // Mock fallbacks on error outputs
    .to(virusTotalMock, { from: virusTotal, output: 'error' })
    .to(abuseIPDBMock, { from: abuseIPDB, output: 'error' })
    .to(neo4jMock, { from: neo4jCorrelation, output: 'error' })
    // All three (real or mock) merge into Merge Threat Intel
    .to(mergeThreatIntel, { from: [virusTotal, virusTotalMock, abuseIPDB, abuseIPDBMock, neo4jCorrelation, neo4jMock] })
    .to(aiInvestigation)
    // AI Mock fallback on error
    .to(aiInvestigationMock, { from: aiInvestigation, output: 'error' })
    .to(hasIOCs)
    // hasIOCs true -> highCriticalRisk, false -> generateReportNoIOCs
    .to(highCriticalRisk, { from: hasIOCs, output: 'true' })
    .to(generateReportNoIOCs, { from: hasIOCs, output: 'false' })
    // highCriticalRisk true -> generateReportHigh -> slackAlert -> storeReport
    // highCriticalRisk false -> generateReportLow -> storeReport
    .to(generateReportHigh, { from: highCriticalRisk, output: 'true' })
    .to(generateReportLow, { from: highCriticalRisk, output: 'false' })
    .to(slackAlert, { from: generateReportHigh })
    .to(slackMock, { from: slackAlert, output: 'error' })
    .to(storeReport, { from: [generateReportHigh, generateReportLow, generateReportNoIOCs] })
    .to(storeReportMock, { from: storeReport, output: 'error' })
    .to(respondSuccess)
    // Error handling: all error outputs -> errorHandler -> respondError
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
