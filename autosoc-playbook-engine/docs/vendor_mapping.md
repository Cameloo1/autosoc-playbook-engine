# Vendor Mapping: Splunk SOAR and Cortex XSOAR

This document shows how the Python-based AutoSOC playbooks would map to enterprise SOAR platforms: **Splunk SOAR** (formerly Phantom) and **Cortex XSOAR** (formerly Demisto). This mapping demonstrates how the custom playbook engine's logic translates to vendor SOAR concepts such as incidents, containers, playbooks, apps, integrations, and automations.

Each playbook section maps the AutoSOC implementation to equivalent constructs in both platforms, showing how the enrichment steps, scoring logic, and automated actions would be implemented using vendor-native components.

## Phishing Playbook

### Splunk SOAR (Phantom) Mapping

**Source Event**
- Notable events or alerts from Splunk Enterprise Security (ES) correlation searches for suspicious email activity.
- Email security gateway alerts (e.g., Mimecast, Proofpoint, Microsoft Defender for Office 365).
- User-reported suspicious emails via security awareness platforms.

**Container and Artifacts**

The SOAR playbook would create a container with email artifacts containing:
- **Email artifact fields**:
  - `cef.from`: Sender email address (maps to `Alert.raw_data.sender`).
  - `cef.to`: Recipients list (maps to `Alert.raw_data.recipients`).
  - `cef.subject`: Email subject (maps to `Alert.raw_data.subject`).
  - `cef.emailBody`: Email body text (maps to `Alert.raw_data.body`).
  - `cef.requestURL`: Extracted URLs (maps to `Alert.raw_data.urls`).
  - `cef.fileName`: Attachment names (maps to `Alert.raw_data.attachments`).

**Playbook Flow**

1. **Ingest notable event** → Create container and email artifacts from Splunk ES or email gateway alert.

2. **Email parse block** → Extract sender domain, URLs from body (if not in `urls` field), and attachment filenames using built-in email parsing or regex utilities.

3. **Email Security & DNS Enrichment app actions**:
   - DNS resolution app (`dns/resolve` or custom app): Lookup MX, SPF, DMARC, DKIM selector records for sender domain - maps to `email_security_client.get_dns_records()`.
   - Reverse DNS app (`dns/reverse_lookup` or custom app): PTR record lookup for sending IP - maps to `email_security_client.get_reverse_dns()`.
   - Email authentication app or custom Python block: SPF/DKIM/DMARC evaluation (via email header parsing or custom logic) - maps to `email_security_client.get_email_auth_results()`.

4. **WHOIS app actions**:
   - WHOIS app (`whois/domain_lookup`): Domain registration information (registrar, creation dates, country, organization, privacy protection) - maps to `whois_client.get_whois()`.

5. **DomainTools app actions**:
   - DomainTools app (`domaintools/domain_profile` or custom app): Domain risk profile (risk score, proximity score, phishing/malware hosting flags, parking detection) - maps to `domaintools_client.get_domaintools_profile()`.

6. **Threat intelligence app actions**:
   - Domain/IP/URL reputation lookups using VirusTotal, ThreatConnect, or Open Threat Exchange (OTX) apps.
   - Map `threat_intel_client.check_domain()` calls to `virustotal/domain_reputation` or `threatconnect/domain_search` actions.
   - Domain age lookup via WHOIS app or custom Python script.

7. **Custom Python block** (or decision blocks):
   - Apply extended scoring logic from `PhishingPlaybook.score()`:
     - Traditional indicators: Check if domain in known bad list, domain age < 30 days, brand impersonation, multiple recipients, dangerous attachments.
     - Email authentication: Evaluate SPF/DKIM/DMARC pass/fail status and DMARC policy.
     - DNS hygiene: Check for missing SPF/DMARC records, PTR record mismatch.
     - WHOIS: Check privacy-protected registration status.
     - DomainTools: Evaluate risk scores and threat flags (phishing/malware hosting, parking).
   - Calculate score using custom Python script that sums point contributions from all enrichment sources.

8. **Decision block**:
   - **If score < 20**: Close container as "benign" with note, no further actions.
   - **If 20 ≤ score ≤ 59**: Create ticket (ServiceNow/Jira app), assign to analyst, set container severity to "medium".
   - **If score ≥ 60**: Execute quarantine action (email gateway app: `mimecast/quarantine_email` or `proofpoint/quarantine_message`), create ticket, set container severity to "high", mark container as "closed" with status "contained".

9. **Update container** → Set severity, status, and add notes summarizing the decision and score breakdown.

In Phantom/Splunk SOAR, these enrichment steps would be implemented as a chain of actions that populate container artifacts and fields (SPF/DKIM/DMARC status, DNS/WHOIS results, DomainTools risk, and traditional TI), which are then evaluated by a custom decision block equivalent to the `score_phishing` logic in this project.

**Key Phantom Constructs**:
- **Container**: Represents the incident/alert (equivalent to `Case` in AutoSOC).
- **Artifact**: Email data fields (equivalent to `Alert.raw_data`).
- **Playbook**: Orchestrates the workflow steps.
- **App Actions**: VirusTotal, ThreatConnect, email gateway integrations for enrichment and actions.
- **Custom Code**: Python blocks for scoring logic if not expressible via decision blocks.

### Cortex XSOAR Mapping

**Incident Type**
- `Phishing` or `Email Phishing` incident type with custom fields.

**Key Incident Fields**
- `Email From`: Sender address (maps to `Alert.raw_data.sender`).
- `Email To`: Recipients (maps to `Alert.raw_data.recipients`).
- `Email Subject`: Subject line (maps to `Alert.raw_data.subject`).
- `Email Body/HTML`: Email content (maps to `Alert.raw_data.body`).
- `Email Attachments`: Attachment list (maps to `Alert.raw_data.attachments`).
- `Domain Name`: Extracted domains (computed field).
- `URL`: Extracted URLs (computed field).
- `Risk Score`: Calculated score (computed field).
- `Playbook Status`: Playbook execution status.

**Playbook Structure**

1. **Incident Creation**:
   - Phishing incident created from email gateway integration or email security integration.
   - Incident fields populated from email artifact.

2. **Enrichment Commands**:
   - `!dns-resolve`: DNS record lookup for sender domain (MX, SPF, DMARC, DKIM selectors) - maps to `email_security_client.get_dns_records()`.
   - `!reverse-dns`: Reverse DNS (PTR) lookup for sending IP - maps to `email_security_client.get_reverse_dns()`.
   - `!whois`: WHOIS lookup for domain registration information (registrar, creation dates, country, organization, privacy protection) - maps to `whois_client.get_whois()`.
   - `!domaintools-domain-profile` or custom DomainTools integration: Domain risk profile (risk score, proximity score, phishing/malware hosting flags, parking detection) - maps to `domaintools_client.get_domaintools_profile()`.
   - Custom email authentication automation: SPF/DKIM/DMARC evaluation (via email header analysis or custom script) - maps to `email_security_client.get_email_auth_results()`.
   - `!email-reputation` (custom script or integration): Checks sender domain reputation - maps to traditional threat intel.
   - `!url`: URL reputation check (using VirusTotal, ThreatCrowd, or AbuseIPDB integrations).
   - `!domain`: Domain lookup (WHOIS, VirusTotal, or PassiveTotal integration) for age calculation.
   - `!file`: Attachment analysis if needed.
   
   These commands populate incident fields equivalent to enrichment data:
   - SPF/DKIM/DMARC results → `email_auth` field
   - DNS + reverse DNS → `dns` and `reverse_dns` fields
   - WHOIS data → `whois` field
   - DomainTools profile → `domaintools` field
   - Traditional TI → domain reputation and age fields

3. **Custom Automation/Script**:
   - Implement scoring logic from `PhishingPlaybook.score()`:
     - Use `executeCommand()` to retrieve enrichment results from incident context (email auth, DNS, WHOIS, DomainTools, traditional TI).
     - Apply point contributions from the extended scoring model:
       - Traditional indicators: domain in blocklist +80, domain age < 30 days +20, brand impersonation +20, dangerous attachments +20, multiple recipients +10.
       - Email authentication: SPF fail +10, DKIM fail +10, DMARC fail +15, DMARC policy fail +15.
       - DNS hygiene: missing SPF record +5, missing DMARC record +5, PTR mismatch +10.
       - WHOIS: privacy-protected registration +5.
       - DomainTools: risk score ≥ 80 +30, risk score ≥ 60 +20, phishing hosting +30, malware hosting +30.
     - Calculate total score and store in `incident.risk_score`.
   - Can be implemented as a Python automation script or JavaScript automation that evaluates all enrichment sources before applying the scoring logic.

4. **Conditional Tasks**:
   - **Low score (< 20)**: Close incident as "False Positive" with note, mark playbook as complete.
   - **Medium score (20-59)**: Create task for analyst review, set incident severity to "Medium", wait for manual approval.
   - **High score (≥ 60)**: 
     - Execute `!blockEmail` command (email gateway integration) to quarantine email.
     - Create task for incident review.
     - Set incident severity to "High".
     - Create Jira/ServiceNow ticket using `!createIssue` command.
     - Mark playbook as complete with status "Contained".

5. **Update Incident Fields**:
   - Set `incident.severity` based on score tier.
   - Set `incident.risk_score` to calculated score.
   - Add incident note with score breakdown and decision rationale.

**Key XSOAR Constructs**:
- **Incident**: Represents the alert/case (equivalent to `Case` in AutoSOC, created from `Alert`).
- **Playbook**: Automation workflow (equivalent to `BasePlaybook.run_playbook()`).
- **Commands**: Integration actions (e.g., `!virustotal-domain`, `!jira-create-issue`) equivalent to service function calls.
- **Automations**: Custom Python/JavaScript scripts for scoring logic.
- **Tasks**: Manual analyst actions within the playbook.

---

## Impossible Travel Playbook

### Splunk SOAR (Phantom) Mapping

**Source Event**
- Notable events from Splunk ES correlation searches for suspicious login patterns.
- Identity provider logs (Azure AD, Okta, Active Directory) ingested via SIEM.
- Login event alerts from authentication monitoring tools.

**Container and Artifacts**

Container created with authentication artifacts:
- **Authentication artifact fields**:
  - `cef.sourceUserId` or `cef.user`: User identifier (maps to `Alert.raw_data.user_id`).
  - `cef.sourceAddress`: Source IP (maps to `Alert.raw_data.src_ip`).
  - `cef.deviceCustomString1`: User-agent (maps to `Alert.raw_data.user_agent`).
  - `cef.deviceEventClassId`: Event timestamp (maps to `Alert.raw_data.login_time`).
  - Custom fields for previous login IP and timestamp (if available from SIEM correlation).

**Playbook Flow**

1. **Ingest notable event** → Create container with authentication artifacts.

2. **User baseline lookup**:
   - Use custom Python script or database lookup app to retrieve user baseline.
   - Map `user_baseline.get_user_baseline()` to custom asset list or database query.
   - Retrieve `known_countries`, `known_devices`, `last_login` information.

3. **GeoIP app actions**:
   - Use MaxMind GeoIP app (`maxmind/geo_ip`) or IPStack app to get geographic information for current and previous login IPs.
   - Map `geoip_client.get_geo()` to `maxmind/geo_ip` action.
   - Extract country, city, coordinates.

4. **Impossible travel calculation** (custom Python block):
   - Implement Haversine distance calculation from `ImpossibleTravelPlaybook._calculate_distance_km()`.
   - Compare travel distance against time difference (max realistic speed ~1000 km/h).
   - Flag if impossible travel detected.

5. **Threat intelligence app actions**:
   - IP reputation check via VirusTotal or AbuseIPDB app.
   - ASN lookup via MaxMind or custom ASN database app to check for VPN/hosting ASNs.
   - Map `threat_intel_client.check_ip()` to `virustotal/ip_reputation` or `abuseipdb/check_ip`.

6. **Scoring and decision** (custom Python block):
   - Apply scoring logic from `ImpossibleTravelPlaybook.score()`:
     - New country: +30 points.
     - Impossible travel: +40 points.
     - VPN/hosting ASN: +20 points.
     - New device: +10 points.
   - Calculate total score.

7. **Decision block**:
   - **If score < 30**: Close container as "benign", add note.
   - **If 30 ≤ score ≤ 59**: Create ticket, assign to analyst for user verification, set severity to "medium".
   - **If score ≥ 60**: 
     - Execute directory app actions (`activedirectory/disable_user` or `okta/suspend_user`) to disable account.
     - Execute directory app action (`activedirectory/reset_password` or `okta/reset_password`) to force password reset.
     - Create ticket with high priority.
     - Set container severity to "high".

8. **Update container** → Add notes with travel analysis, score breakdown, and recommended actions.

**Key Phantom Constructs**:
- **Asset lists**: Store user baselines (known countries, devices).
- **Directory apps**: Active Directory, Okta, Azure AD integrations for account actions.
- **GeoIP apps**: MaxMind, IPStack for geographic enrichment.
- **Custom Python blocks**: Implement scoring and travel calculation logic.

### Cortex XSOAR Mapping

**Incident Type**
- `Suspicious Login` or `Impossible Travel` incident type.

**Key Incident Fields**
- `Username`: User identifier (maps to `Alert.raw_data.user_id`).
- `Source IP`: Login source IP (maps to `Alert.raw_data.src_ip`).
- `User Agent`: User-agent string (maps to `Alert.raw_data.user_agent`).
- `Login Time`: Current login timestamp (maps to `Alert.raw_data.login_time`).
- `Previous Login IP`: Previous login IP (if available).
- `Previous Login Time`: Previous login timestamp (if available).
- `Current Country`: Extracted from GeoIP (computed field).
- `Risk Score`: Calculated score (computed field).

**Playbook Structure**

1. **Incident Creation**:
   - Suspicious login incident created from Splunk, Azure Sentinel, or identity provider integration.

2. **Enrichment Commands**:
   - `!ip`: IP geolocation and reputation (using MaxMind, AbuseIPDB, or VirusTotal integration).
   - `!ad-get-user` or `!okta-get-user`: Retrieve user profile and baseline from directory.
   - `!geoip`: Geographic information lookup (if not included in `!ip` command).

3. **Custom Automation/Script**:
   - Implement impossible travel calculation from `ImpossibleTravelPlaybook._check_impossible_travel()`:
     - Calculate distance using Haversine formula.
     - Compare against time difference.
   - Implement scoring logic from `ImpossibleTravelPlaybook.score()`:
     - Calculate points for new country, impossible travel, VPN/hosting, new device.
     - Store total score in `incident.risk_score`.

4. **Conditional Tasks**:
   - **Low score (< 30)**: Close incident as "False Positive" with note.
   - **Medium score (30-59)**: 
     - Create task: "Verify login activity with user".
     - Set incident severity to "Medium".
     - Wait for analyst input or user verification.
   - **High score (≥ 60)**:
     - Execute `!ad-disable-account` or `!okta-suspend-user` command to disable account.
     - Execute `!ad-reset-password` or `!okta-reset-password` command to force password reset.
     - Create Jira/ServiceNow ticket using `!createIssue`.
     - Set incident severity to "High".
     - Add incident note: "High risk detected. Account disabled and password reset initiated."

5. **Update Incident Fields**:
   - Set `incident.severity`, `incident.risk_score`.
   - Add incident note with travel analysis and score breakdown.

**Key XSOAR Constructs**:
- **Directory Integrations**: Active Directory, Okta, Azure AD for user management actions.
- **IP Enrichment**: MaxMind, AbuseIPDB, VirusTotal for GeoIP and reputation.
- **Custom Automations**: Python scripts for travel calculation and scoring.
- **Conditional Logic**: Playbook tasks with `if-then-else` conditions based on score thresholds.

---

## Outbound Beacon Playbook

### Splunk SOAR (Phantom) Mapping

**Source Event**
- Notable events from Splunk ES correlation searches for outbound beaconing patterns.
- Network flow logs (firewall, proxy, network monitoring tools) ingested via SIEM.
- EDR (Endpoint Detection and Response) alerts for suspicious outbound connections.

**Container and Artifacts**

Container created with network connection artifacts:
- **Network artifact fields**:
  - `cef.sourceHostName` or `cef.destinationHostName`: Host identifier (maps to `Alert.raw_data.host_id`).
  - `cef.destinationAddress`: Destination IP (maps to `Alert.raw_data.dst_ip`).
  - `cef.destinationDnsDomain`: Destination domain (maps to `Alert.raw_data.dst_domain`).
  - `cef.destinationPort`: Destination port (maps to `Alert.raw_data.dst_port`).
  - `cef.processName`: Process name (maps to `Alert.raw_data.process_name`).
  - `cef.filePath`: Process path (maps to `Alert.raw_data.process_path`).
  - `cef.deviceCustomNumber1`: Connection count (maps to `Alert.raw_data.connections_count`).
  - Custom fields for time window and connection timestamps.

**Playbook Flow**

1. **Ingest notable event** → Create container with network connection artifacts.

2. **Threat intelligence app actions**:
   - Domain reputation check via VirusTotal, ThreatConnect, or PassiveTotal app.
   - IP reputation check via VirusTotal or AbuseIPDB app.
   - Map `threat_intel_client.check_domain()` and `check_ip()` to vendor app actions.
   - Check for known C2 indicators in threat intel feeds.

3. **Host baseline lookup**:
   - Use asset list or CMDB app to retrieve host criticality and profile.
   - Map `asset_baseline.get_host_profile()` to asset lookup.

4. **Beaconing pattern detection** (custom Python block):
   - Calculate connection frequency: `connections_count / time_window_minutes`.
   - Flag if `connections_count >= 50` OR frequency >= 1.0/minute.
   - Map `OutboundBeaconPlaybook._is_high_frequency_beacon()` logic.

5. **Suspicious process detection** (custom Python block or filter decision):
   - Check process name against suspicious list (svchost.exe, powershell.exe, etc.).
   - Check process path for suspicious locations (AppData, Temp directories).
   - Map `OutboundBeaconPlaybook._is_suspicious_process()` logic.

6. **Scoring and decision** (custom Python block):
   - Apply scoring logic from `OutboundBeaconPlaybook.score()`:
     - Known C2 destination: +70 points.
     - High connection frequency: +20 points.
     - High criticality host: +20 points.
     - Suspicious process: +10 points.
   - Calculate total score.

7. **Decision block**:
   - **If score < 30**: Log monitoring action, close container, no case creation.
   - **If 30 ≤ score ≤ 69**: Create ticket for analyst review, set container severity to "high".
   - **If score ≥ 70**: 
     - Execute EDR app action (`crowdstrike/contain_host` or `sentinelone/isolate_endpoint`) to isolate host.
     - Create ticket with critical priority.
     - Set container severity to "critical", mark as "contained".

8. **Update container** → Add notes with beaconing analysis, C2 indicators, and isolation rationale.

**Key Phantom Constructs**:
- **EDR Apps**: CrowdStrike, SentinelOne, Carbon Black integrations for host isolation.
- **Network TI Apps**: VirusTotal, ThreatConnect, PassiveTotal for destination reputation.
- **Asset Management**: CMDB or asset list apps for host criticality lookup.
- **Custom Python blocks**: Implement beaconing pattern detection and scoring logic.

### Cortex XSOAR Mapping

**Incident Type**
- `C2 Beaconing` or `Suspicious Outbound Connection` incident type.

**Key Incident Fields**
- `Hostname`: Host identifier (maps to `Alert.raw_data.host_id`).
- `Destination IP`: Destination IP address (maps to `Alert.raw_data.dst_ip`).
- `Destination Domain`: Destination domain (maps to `Alert.raw_data.dst_domain`).
- `Destination Port`: Destination port (maps to `Alert.raw_data.dst_port`).
- `Process Name`: Process making connection (maps to `Alert.raw_data.process_name`).
- `Process Path`: Process path (maps to `Alert.raw_data.process_path`).
- `Connection Count`: Number of connections (maps to `Alert.raw_data.connections_count`).
- `Risk Score`: Calculated score (computed field).

**Playbook Structure**

1. **Incident Creation**:
   - C2 beaconing incident created from network monitoring, firewall, or EDR integration.

2. **Enrichment Commands**:
   - `!domain`: Domain reputation check (VirusTotal, ThreatCrowd, PassiveTotal integration).
   - `!ip`: IP reputation check (VirusTotal, AbuseIPDB integration).
   - `!url`: URL reputation if applicable.
   - `!endpoint`: Host information and criticality lookup (EDR or asset management integration).

3. **Custom Automation/Script**:
   - Implement beaconing pattern detection from `OutboundBeaconPlaybook._is_high_frequency_beacon()`.
   - Implement suspicious process detection from `OutboundBeaconPlaybook._is_suspicious_process()`.
   - Implement scoring logic from `OutboundBeaconPlaybook.score()`:
     - Calculate points for C2 destination, beaconing frequency, host criticality, suspicious process.
     - Store total score in `incident.risk_score`.

4. **Conditional Tasks**:
   - **Low score (< 30)**: Log monitoring note, close incident as "Benign".
   - **Medium-High score (30-69)**: 
     - Create task for analyst review.
     - Set incident severity to "High".
     - Create ticket for investigation.
   - **Critical score (≥ 70)**:
     - Execute `!crowdstrike-contain-host` or `!sentinelone-isolate` command to isolate host.
     - Create ticket with critical priority.
     - Set incident severity to "Critical".
     - Add incident note: "Critical C2 beaconing detected. Host isolated."

5. **Update Incident Fields**:
   - Set `incident.severity`, `incident.risk_score`.
   - Add incident note with beaconing analysis and score breakdown.

**Key XSOAR Constructs**:
- **EDR Integrations**: CrowdStrike, SentinelOne, Carbon Black, Microsoft Defender for Endpoint for host isolation.
- **Threat Intel Integrations**: VirusTotal, ThreatCrowd, PassiveTotal for destination reputation.
- **Custom Automations**: Python scripts for beaconing pattern detection and scoring.
- **Conditional Branching**: Playbook tasks with score-based conditions for response actions.

---

## Brute-Force / Password Spray Playbook

### Splunk SOAR (Phantom) Mapping

**Source Event**
- Notable events from Splunk ES correlation searches for authentication failures.
- Identity provider logs (Azure AD, Okta, Active Directory) with aggregated failure counts.
- SIEM alerts for brute-force or password spray patterns.

**Container and Artifacts**

Container created with authentication failure artifacts:
- **Authentication artifact fields**:
  - `cef.sourceAddress`: Source IP (maps to `Alert.raw_data.src_ip`).
  - `cef.destinationUserId` or custom field: Targeted accounts list (maps to `Alert.raw_data.targeted_accounts`).
  - Custom fields: `failed_attempts`, `successful_attempts`, `privileged_accounts`, `window_seconds`.

**Playbook Flow**

1. **Ingest notable event** → Create container with authentication artifacts containing aggregated failure data.

2. **Aggregation check** (if not pre-aggregated by SIEM):
   - Use custom Python script to aggregate login failures by source IP.
   - Count targeted accounts, privileged accounts, failed/successful attempts.
   - Map `BruteForcePlaybook.enrich()` aggregation logic.

3. **Threat intelligence app actions**:
   - IP reputation check via VirusTotal or AbuseIPDB app.
   - Map `threat_intel_client.check_ip()` to vendor app action.
   - Check if IP is in blocklist.

4. **Scoring and decision** (custom Python block):
   - Apply scoring logic from `BruteForcePlaybook.score()`:
     - Many accounts targeted (>= 5): +40 points (password spray indicator).
     - Many failed attempts (>= 20): +30 points.
     - Privileged accounts targeted (>= 1): +20 points.
     - IP in TI blocklist: +20 points.
   - Calculate total score.

5. **Decision block**:
   - **If score < 30**: Close container as "noise", no further actions.
   - **If 30 ≤ score ≤ 59**: 
     - Execute firewall app action (`paloalto/block_ip` or `checkpoint/block_ip`) with temporary block (e.g., 24 hours).
     - Create ticket for analyst review.
     - Set container severity to "medium".
   - **If score ≥ 60**: 
     - Execute firewall app action (`paloalto/block_ip` or `checkpoint/block_ip`) with permanent block.
     - Execute notification app (`email/send_email` or Slack app) to notify security team.
     - Execute directory app actions (`activedirectory/lock_account` for targeted accounts if needed).
     - Create ticket with high priority.
     - Set container severity to "high".

6. **Update container** → Add notes with attack summary (IP, accounts targeted, privileged accounts, attempts).

**Key Phantom Constructs**:
- **Firewall Apps**: Palo Alto Networks, Check Point, Fortinet integrations for IP blocking.
- **Directory Apps**: Active Directory, Okta for account locking if needed.
- **Notification Apps**: Email, Slack for security team alerts.
- **Custom Python blocks**: Implement aggregation and scoring logic.

### Cortex XSOAR Mapping

**Incident Type**
- `Brute Force Attack` or `Authentication Anomaly` incident type.

**Key Incident Fields**
- `Source IP`: Attack source IP (maps to `Alert.raw_data.src_ip`).
- `Target Accounts`: List of targeted accounts (maps to `Alert.raw_data.targeted_accounts`).
- `Failed Attempts`: Count of failed attempts (computed field).
- `Successful Attempts`: Count of successful attempts (computed field).
- `Privileged Accounts`: Count of privileged accounts targeted (computed field).
- `Risk Score`: Calculated score (computed field).

**Playbook Structure**

1. **Incident Creation**:
   - Brute force incident created from Splunk, Azure Sentinel, or identity provider integration with aggregated failure data.

2. **Enrichment Commands**:
   - `!ip`: IP reputation check (VirusTotal, AbuseIPDB integration).
   - `!ad-get-user` or `!okta-get-user`: Check if targeted accounts are privileged (if not pre-aggregated).

3. **Custom Automation/Script**:
   - Implement aggregation logic from `BruteForcePlaybook.enrich()` if not pre-aggregated:
     - Count total accounts, privileged accounts, failed/successful attempts.
   - Implement scoring logic from `BruteForcePlaybook.score()`:
     - Calculate points for password spray, failed attempts, privileged accounts, TI blocklist.
     - Store total score in `incident.risk_score`.

4. **Conditional Tasks**:
   - **Low score (< 30)**: Close incident as "Noise" with note.
   - **Medium score (30-59)**: 
     - Execute `!panorama-block-ip` or `!checkpoint-block-ip` command with temporary duration (24 hours).
     - Create ticket for analyst review.
     - Set incident severity to "Medium".
   - **High score (≥ 60)**:
     - Execute `!panorama-block-ip` or `!checkpoint-block-ip` command with permanent block.
     - Execute `!send-mail` or `!slack-send` command to notify security team.
     - Optionally execute `!ad-disable-account` for targeted accounts if evidence suggests compromise.
     - Create ticket with high priority.
     - Set incident severity to "High".
     - Add incident note: "High-risk password spray detected. IP blocked and security notified."

5. **Update Incident Fields**:
   - Set `incident.severity`, `incident.risk_score`.
   - Add incident note with attack summary and score breakdown.

**Key XSOAR Constructs**:
- **Firewall Integrations**: Palo Alto Networks, Check Point, Fortinet for IP blocking.
- **Notification Integrations**: Email, Slack, Teams for security alerts.
- **Directory Integrations**: Active Directory, Okta for account management if needed.
- **Custom Automations**: Python scripts for aggregation and scoring logic.
- **Conditional Tasks**: Score-based branching for temporary vs permanent blocking.

---

## Cross-Platform Comparison

### Key Mapping Concepts

| AutoSOC Concept | Splunk SOAR (Phantom) | Cortex XSOAR |
|----------------|----------------------|--------------|
| `Alert` | Container with Artifacts | Incident (created from integration) |
| `Case` | Container (after triage) | Incident (after enrichment) |
| `ActionLog` | Container notes + App action results | Incident notes + Command outputs |
| `BasePlaybook.run_playbook()` | Phantom Playbook | XSOAR Playbook |
| `enrich()` method | App actions + Custom Python blocks | Integration commands + Automations |
| `score()` method | Custom Python block or Decision blocks | Custom Automation/Script |
| `decide()` method | Decision blocks with conditions | Conditional tasks with `if-then-else` |
| `execute()` method | App actions (quarantine, isolate, block) | Integration commands (block, isolate, notify) |
| `action_service.simulate_*()` | App action results | Command execution results |
| Threat intel utilities | TI Apps (VirusTotal, ThreatConnect) | TI Integrations (VirusTotal, AbuseIPDB) |
| GeoIP utilities | GeoIP Apps (MaxMind, IPStack) | IP Enrichment commands (MaxMind) |
| User/Asset baselines | Asset lists or Database lookups | Asset management integrations or custom scripts |

### Implementation Notes

**Scoring Logic**: Both platforms can implement scoring via:
- **Splunk SOAR**: Custom Python blocks within playbooks, or decision blocks with point accumulation.
- **Cortex XSOAR**: Custom Python automation scripts, or JavaScript automations that calculate scores from incident context.

**Response Actions**: Both platforms support:
- **Email quarantine**: Email gateway integrations (Mimecast, Proofpoint).
- **Host isolation**: EDR integrations (CrowdStrike, SentinelOne).
- **IP blocking**: Firewall integrations (Palo Alto, Check Point).
- **Account actions**: Directory integrations (Active Directory, Okta).

**Enrichment**: Both platforms rely on:
- **Threat intelligence**: Vendor apps/integrations for domain/IP reputation, C2 indicators.
- **Geographic data**: GeoIP apps/integrations for location lookups.
- **Baselines**: Custom asset lists, databases, or integrations for user/asset profiles.

**Decision Thresholds**: Both platforms use:
- **Conditional logic**: Score-based branching to determine actions (auto-close, case creation, automated response).
- **Severity mapping**: Score tiers map to incident/container severity levels (low, medium, high, critical).

The AutoSOC playbook logic translates directly to vendor SOAR platforms using these mappings, allowing security teams to implement equivalent automation in enterprise SOAR tools while maintaining the same risk-based decision-making approach.

