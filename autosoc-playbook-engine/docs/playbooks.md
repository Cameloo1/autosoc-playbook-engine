# Playbooks

This document describes the logic, scoring rules, and actions for each playbook in the AutoSOC Playbook Engine. Each playbook follows a consistent pattern: enrichment, scoring, decision-making, and execution.

## Phishing Playbook

### Use Case

The Phishing playbook detects and responds to suspicious email alerts that may represent phishing campaigns, credential harvesting attempts, or malware delivery via email. It handles alerts from email security gateways, user reports, or security awareness platforms.

**Threat Model**: Identifies emails with malicious sender domains, brand impersonation, suspicious URLs, dangerous attachments, or patterns indicating credential phishing.

### Data Model / Fields

**Alert Type**: `"phishing"`

**Alert.raw_data Fields Used**:
- `sender` (string): Email address of the sender (e.g., "attacker@malicious-domain.com")
- `recipients` (list): List of recipient email addresses (internal company addresses)
- `subject` (string): Email subject line
- `urls` (list, optional): List of extracted URLs from the email
- `body` (string, optional): Email body text (used to extract URLs if `urls` is not provided)
- `attachments` (list, optional): List of attachment metadata (dict with `name`/`filename` or string filenames)

**Enrichment Data Stored** (`Alert.enriched_data`):
- `sender_domain`: Extracted domain from sender email
- `url_domains`: List of domains extracted from URLs
- `all_domains`: Set of all unique domains (sender + URLs)
- `domains_reputation`: Dictionary mapping domain → reputation ("benign", "suspicious", "malicious")
- `domains_age_days`: Dictionary mapping domain → age in days
- `has_known_bad_domain`: Boolean flag if any domain is in threat intel blocklist
- `has_young_domain`: Boolean flag if any domain age < 30 days
- `is_brand_impersonation`: Boolean flag if subject contains brand keywords
- `recipient_count`: Number of recipients
- `has_multiple_internal_recipients`: Boolean flag if recipients > 2
- `has_dangerous_attachment`: Boolean flag if any attachment has dangerous extension
- `email_auth`: Dictionary with SPF/DKIM/DMARC authentication results
- `dns`: Dictionary with DNS record information (MX, SPF, DMARC, DKIM selectors)
- `reverse_dns`: Dictionary with PTR record and sender domain matching
- `whois`: Dictionary with domain registration information
- `domaintools`: Dictionary with domain risk profile and threat flags

### Enrichment Sources

The phishing playbook performs comprehensive enrichment using multiple data sources to build a layered view of email security and domain infrastructure:

- **Email authentication (SPF, DKIM, DMARC) for the sender domain**
  - SPF pass/fail status
  - DKIM pass/fail status
  - DMARC pass/fail status and policy (`none`, `quarantine`, `reject`)

- **DNS and reverse DNS**
  - MX records for the sender domain
  - Presence of SPF, DKIM, and DMARC DNS records
  - PTR (reverse DNS) record for the sending IP
  - Whether the PTR hostname is consistent with the sender domain

- **WHOIS**
  - Registrar information
  - Domain creation and update dates
  - Registrant country and organization
  - Whether WHOIS is privacy-protected

- **DomainTools-style profile**
  - Domain risk score (0–100)
  - Proximity or related-infrastructure risk score
  - Flags for phishing hosting, malware hosting, or parked domains

- **Traditional threat intel**
  - Membership in a known-bad domain list
  - Domain age (in days)
  - Brand impersonation indicators (e.g., suspicious subject/body keywords)
  - Attachment risk indicators (dangerous file types, suspicious names)

### Enrichment Steps

1. **Domain Extraction**:
   - Extracts domain from sender email address.
   - Extracts domains from `urls` field (if present).
   - Falls back to regex extraction from `body` text if `urls` is missing.

2. **Email Security & DNS Enrichment**:
   - Uses `autosoc.utils.email_security_client.get_email_auth_results()` for SPF/DKIM/DMARC evaluation.
   - Uses `autosoc.utils.email_security_client.get_dns_records()` for DNS record presence checks.
   - Uses `autosoc.utils.email_security_client.get_reverse_dns()` for PTR record lookup and sender domain matching.

3. **WHOIS Enrichment**:
   - Uses `autosoc.utils.whois_client.get_whois()` to retrieve domain registration information.

4. **DomainTools-style Risk Profiling**:
   - Uses `autosoc.utils.domaintools_client.get_domaintools_profile()` to retrieve domain risk scores and threat flags.

5. **Threat Intelligence Lookups**:
   - Uses `autosoc.utils.threat_intel_client.check_domain()` for each domain.
   - Checks against known bad domains list.
   - Retrieves domain age via `threat_intel_client.get_domain_age_days()`.

6. **Brand Impersonation Detection**:
   - Scans subject line for brand keywords: "Microsoft", "PayPal", "Bank", "Amazon", "Apple", "Google", "Netflix", "eBay".
   - Case-insensitive string matching.

7. **Attachment Analysis**:
   - Checks attachment filenames for dangerous extensions: `.exe`, `.js`, `.vbs`, `.scr`, `.bat`, `.ps1`, `.com`, `.pif`, `.cmd`.

8. **Recipient Analysis**:
   - Counts recipients (handles both `recipients` list and singular `recipient` field).
   - Flags if more than 2 internal recipients (indicates broad targeting).

### Extended Scoring Model

The scoring model combines traditional threat intelligence indicators with email authentication, DNS hygiene, WHOIS analysis, and domain risk profiling to provide a comprehensive risk assessment:

| Condition                                            | Points |
|------------------------------------------------------|--------|
| Sender domain in known bad domain list               | +80    |
| Domain age < 30 days                                 | +20    |
| Brand impersonation keyword in subject/body          | +20    |
| Multiple internal recipients                         | +10    |
| Dangerous attachment extension                       | +20    |
| SPF check fails                                      | +10    |
| DKIM check fails                                     | +10    |
| DMARC check fails                                    | +15    |
| DMARC policy is `quarantine`/`reject` and fails      | +15    |
| SPF record missing in DNS                            | +5     |
| DMARC record missing in DNS                          | +5     |
| WHOIS shows privacy-protected registration           | +5     |
| DomainTools risk score ≥ 80                          | +30    |
| DomainTools risk score ≥ 60 (but < 80)               | +20    |
| DomainTools flags phishing hosting                   | +30    |
| DomainTools flags malware hosting                    | +30    |
| Reverse DNS PTR does not match sender domain         | +10    |

**Maximum Possible Score**: 365 points

The total score is used to classify the alert into low, medium, or high risk tiers. High-risk scores (≥ 60) drive automated actions such as email quarantine and case creation, while medium scores (20-59) trigger analyst review, and low scores (< 20) may be auto-closed as benign. The combination of email authentication, DNS analysis, WHOIS data, DomainTools-style risk profiling, and traditional threat intelligence demonstrates layered detection logic similar to what an enterprise SOAR platform would use to differentiate between legitimate marketing emails and sophisticated phishing campaigns.

**Score Breakdown**: The `score()` method returns a tuple `(total_score, breakdown_dict)` where `breakdown_dict` maps condition names to point contributions (e.g., `{"known_bad_domain": 80, "young_domain": 20}`).

### Actions by Score Tier

**Score < 20: Auto-Close as Benign**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"low"`
- `PlaybookDecision.action`: `"AUTO_CLOSE"`
- Case creation: No case created.
- Action log: Single `ActionLog` entry with `action_type="AUTO_CLOSE"`.

**Score 20-59: Review Case (Medium Risk)**
- `Alert.status`: Set to `"IN_PROGRESS"`
- `Alert.severity`: Set to `"medium"`
- `PlaybookDecision.action`: `"REVIEW_CASE"`
- Case creation: Case created with `case_status="NEW"`, `severity="medium"`.
- Action log: `ActionLog` with `action_type="REVIEW_CASE"`.
- Auto-quarantine: Not performed.

**Score ≥ 60: High-Risk Phishing (Auto-Quarantine)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"high"`
- `PlaybookDecision.action`: `"QUARANTINE_AND_CASE"`
- Case creation: Case created with `case_status="NEW"`, then updated to `"CONTAINED"` after quarantine.
- Auto-quarantine: `ActionLog` entry with `action_type="QUARANTINE_EMAIL"` (simulated via `action_service.simulate_quarantine_email()`).
- Action log: Primary `ActionLog` with `action_type="QUARANTINE_AND_CASE"`.

**Implementation Module**: `src/autosoc/playbooks/phishing_email.py`

---

## Impossible Travel Playbook

### Use Case

The Impossible Travel playbook detects suspicious login activity that may indicate account compromise, such as logins from geographically distant locations in a short time window, logins from countries not in a user's baseline, or logins via VPN/hosting providers that suggest malicious activity.

**Threat Model**: Identifies account takeover attempts where an attacker logs in from a location that would be physically impossible given the user's previous login location and time.

### Data Model / Fields

**Alert Type**: `"impossible_travel"`

**Alert.raw_data Fields Used**:
- `user_id` or `user` (string): User identifier
- `src_ip` or `source_ip` (string): Source IP address of the login
- `user_agent` (string): User-agent string of the login
- `login_time` or `timestamp` (string): ISO 8601 timestamp of current login
- `previous_login_time` or `prev_timestamp` (string, optional): ISO 8601 timestamp of previous login
- `previous_login_ip` or `prev_source_ip` (string, optional): IP address of previous login

**Enrichment Data Stored** (`Alert.enriched_data`):
- `user_id`, `src_ip`, `user_agent`: Original fields
- `login_time`, `previous_login_time`: ISO formatted timestamps
- `previous_login_ip`: Previous login IP
- `geo`: GeoIP dictionary for current IP (country, city, lat, lon)
- `baseline`: User baseline dictionary (known_countries, known_devices, last_login)
- `is_new_country_for_user`: Boolean flag if current country not in baseline
- `impossible_travel`: Boolean flag if distance/time calculation indicates impossible travel
- `is_vpn_or_hosting`: Boolean flag if source ASN is VPN or hosting provider
- `is_new_device_for_user`: Boolean flag if user_agent not in baseline
- `asn_type`: ASN type string ("vpn", "hosting", "residential", "unknown")
- `current_country`, `current_city`: Extracted from GeoIP

### Enrichment Steps

1. **User Baseline Lookup**:
   - Uses `autosoc.utils.user_baseline.get_user_baseline()` to retrieve user's historical login patterns.
   - Retrieves `known_countries`, `known_devices`, and `last_login` information.

2. **GeoIP Lookup**:
   - Uses `autosoc.utils.geoip_client.get_geo()` for current login IP.
   - Optionally looks up previous login IP if provided.
   - Extracts country, city, and coordinates (lat/lon).

3. **Impossible Travel Calculation**:
   - Calculates distance between previous and current login locations using Haversine formula.
   - Compares travel distance against time difference (maximum realistic speed ~1000 km/h).
   - Flags if different countries in < 2 hours, or same country with > 5000 km in < 1 hour.

4. **IP Reputation Check**:
   - Uses `autosoc.utils.threat_intel_client.check_ip()` for source IP.
   - Checks ASN type (VPN, hosting, residential) against blocklists.
   - Flags if ASN type is "vpn" or "hosting".

5. **Device Baseline Check**:
   - Compares `user_agent` against user's `known_devices` from baseline.
   - Flags if user-agent is new for this user.

### Scoring Rules

| Condition                                  | Points |
|--------------------------------------------|--------|
| New country for user                       | +30    |
| Impossible travel (distance/time)          | +40    |
| Source ASN is VPN or hosting               | +20    |
| New device / user-agent                    | +10    |

**Maximum Possible Score**: 100 points

### Actions by Score Tier

**Score < 30: Auto-Close (Low Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"low"`
- `PlaybookDecision.action`: `"AUTO_CLOSE"`
- Case creation: No case created.
- Action log: Single `ActionLog` with `action_type="AUTO_CLOSE"`.

**Score 30-59: Verify with User (Medium Risk)**
- `Alert.status`: Set to `"IN_PROGRESS"`
- `Alert.severity`: Set to `"medium"`
- `PlaybookDecision.action`: `"VERIFY_WITH_USER"`
- Case creation: Case created with `case_status="NEW"`, `severity="medium"`.
- Analyst note: System note added: "Verify recent login activity with user. Moderate risk detected."
- Action log: `ActionLog` with `action_type="VERIFY_WITH_USER"`.

**Score ≥ 60: Lock or Reset Recommended (High Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"high"`
- `PlaybookDecision.action`: `"LOCK_OR_RESET_RECOMMENDED"`
- Case creation: Case created with `case_status="NEW"`, `severity="high"`.
- Analyst note: System note added: "High risk detected. Recommend account lock/reset and investigation."
- Action logs:
  - `DISABLE_ACCOUNT_RECOMMENDED`: Recommendation to disable account.
  - `PASSWORD_RESET_RECOMMENDED`: Recommendation to reset password.
  - Optional `CREATE_TICKET`: Ticket creation for incident tracking.

**Implementation Module**: `src/autosoc/playbooks/impossible_travel.py`

---

## Outbound Beacon Playbook

### Use Case

The Outbound Beacon playbook detects potential command-and-control (C2) beaconing activity by identifying suspicious outbound network connections. It analyzes connection frequency, destination reputation, host criticality, and process characteristics to identify malicious beaconing patterns.

**Threat Model**: Identifies hosts making frequent, regular outbound connections to known malicious destinations or suspicious processes that may indicate malware C2 communication.

### Data Model / Fields

**Alert Type**: `"outbound_beacon"`

**Alert.raw_data Fields Used**:
- `host_id` (string): Host identifier
- `dst_ip` (string): Destination IP address
- `dst_domain` (string, optional): Destination domain name
- `dst_port` (integer, optional): Destination port
- `process_name` (string, optional): Process name making the connection
- `process_path` (string, optional): Full path of the process
- `connections_count` (integer): Number of connections in the time window
- `time_window_minutes` (integer): Time window in minutes
- `first_seen`, `last_seen` (strings, optional): Timestamps
- `user_id` (string, optional): User associated with the process

**Enrichment Data Stored** (`Alert.enriched_data`):
- Original raw fields: `host_id`, `dst_ip`, `dst_domain`, `dst_port`, `process_name`, `process_path`, `connections_count`, `time_window_minutes`, etc.
- `ti_domain`: Threat intel result for destination domain
- `ti_ip`: Threat intel result for destination IP
- `host_profile`: Host baseline profile (criticality, type) from `asset_baseline.get_host_profile()`
- `is_known_c2_destination`: Boolean flag if destination is in known C2 blocklist
- `is_high_frequency_beacon`: Boolean flag if connection pattern indicates beaconing (>= 50 connections OR >= 1 per minute)
- `is_high_criticality_host`: Boolean flag if host criticality is "high"
- `is_suspicious_process`: Boolean flag if process name/path matches suspicious patterns

### Enrichment Steps

1. **Threat Intelligence Lookups**:
   - Uses `autosoc.utils.threat_intel_client.check_domain()` for destination domain (if present).
   - Uses `autosoc.utils.threat_intel_client.check_ip()` for destination IP.
   - Flags if destination has malicious reputation or explicit C2 category.

2. **Host Baseline Lookup**:
   - Uses `autosoc.utils.asset_baseline.get_host_profile()` to retrieve host criticality and profile.
   - Flags if host criticality is "high" (e.g., domain controller, critical server).

3. **Beaconing Pattern Detection**:
   - Calculates connection frequency: `connections_count / time_window_minutes`.
   - Flags if `connections_count >= 50` OR frequency >= 1.0 connections/minute.

4. **Suspicious Process Detection**:
   - Checks process name against suspicious list: `svchost.exe`, `rundll32.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`.
   - Checks process path for suspicious locations: `AppData\Roaming`, `AppData\Local\Temp`, `/tmp/`, `/var/tmp/`.
   - Flags if suspicious process name in non-standard location (not `system32`/`syswow64`).

### Scoring Rules

| Condition                                  | Points |
|--------------------------------------------|--------|
| Known C2 destination (IP/domain in blocklist) | +70    |
| High connection frequency (beacon pattern) | +20    |
| High criticality host (server/DC)          | +20    |
| Suspicious process name/path               | +10    |

**Maximum Possible Score**: 120 points

### Actions by Score Tier

**Score < 30: Monitor Only (Low Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"low"`
- `PlaybookDecision.action`: `"MONITOR"`
- Case creation: No case created.
- Action log: `ActionLog` with `action_type="MONITOR"`.

**Score 30-69: Create Case for Review (High Risk)**
- `Alert.status`: Set to `"IN_PROGRESS"`
- `Alert.severity`: Set to `"high"`
- `PlaybookDecision.action`: `"CREATE_CASE"`
- Case creation: Case created with `case_status="NEW"`, `severity="high"`.
- Action log: `ActionLog` with `action_type="CASE_CREATED"`.

**Score ≥ 70: Auto-Isolate Host (Critical Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"critical"`
- `PlaybookDecision.action`: `"ISOLATE_HOST"`
- Case creation: Case created with `case_status="NEW"`, then updated to `"CONTAINED"` after isolation, `severity="critical"`.
- Auto-isolation: `ActionLog` with `action_type="ISOLATE_HOST"` (simulated via `action_service.simulate_isolate_host()`).
- Action log: Additional `ActionLog` with `action_type="URGENT_CASE"` indicating critical threat.

**Implementation Module**: `src/autosoc/playbooks/outbound_beacon.py`

---

## Brute-Force / Password Spray Playbook

### Use Case

The Brute-Force playbook detects and responds to authentication attacks, including brute-force attacks against individual accounts and password spray attacks targeting multiple accounts with common passwords. It aggregates login failures, identifies privileged account targeting, and checks source IP reputation.

**Threat Model**: Identifies attackers attempting to gain unauthorized access through repeated login attempts, with special attention to password spray behavior (many accounts targeted) and privileged account targeting.

### Data Model / Fields

**Alert Type**: `"brute_force"`

**Alert.raw_data Fields Used**:
- `src_ip` (string): Source IP address of the attack
- `targeted_accounts` (list): List of account dictionaries, each containing:
  - `user_id` or `username` (string): Account identifier
  - `is_privileged` (boolean, optional): Flag indicating privileged account
  - `role` (string, optional): Role name (e.g., "admin", "domain_admin")
  - `attempts` (list): List of attempt dictionaries, each containing:
    - `result` (string): "success" or "fail"
    - `timestamp` (string, optional): Attempt timestamp
- `window_seconds` (integer, optional): Time window in seconds (default: 300)

**Enrichment Data Stored** (`Alert.enriched_data["brute_force"]`):
- `total_attempts`: Total number of login attempts across all accounts
- `total_accounts_targeted`: Count of unique accounts targeted
- `privileged_accounts_targeted`: Count of privileged accounts targeted
- `failed_attempts`: Count of failed login attempts
- `successful_attempts`: Count of successful login attempts (may indicate partial compromise)
- `window_seconds`: Time window for aggregation
- `is_in_ti_blocklist`: Boolean flag if source IP is in threat intel blocklist
- `src_ip`: Source IP address

### Enrichment Steps

1. **Aggregation of Account Data**:
   - Iterates through `targeted_accounts` list.
   - Counts total accounts, privileged accounts (by `is_privileged` flag or `role` in `PRIVILEGED_ROLES`: "admin", "service", "domain_admin", "root", "administrator").
   - Counts total attempts, failed attempts (result="fail"), successful attempts (result="success").

2. **Threat Intelligence Check**:
   - Uses `autosoc.utils.threat_intel_client.check_ip()` for source IP.
   - Checks reputation and `is_blocklisted` flag.
   - Flags if IP reputation is "suspicious" or "malicious".

3. **Time Window Analysis**:
   - Extracts `window_seconds` (default: 300 seconds = 5 minutes).
   - Used for context in scoring and decision-making.

### Scoring Rules

| Condition                                  | Points |
|--------------------------------------------|--------|
| Many accounts targeted (>= 5, password spray) | +40    |
| Many failed attempts (>= 20)                | +30    |
| Privileged accounts targeted (>= 1)         | +20    |
| Source IP in threat intel blocklist         | +20    |

**Maximum Possible Score**: 110 points

### Actions by Score Tier

**Score < 30: Close as Noise (Low Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"low"`
- `PlaybookDecision.action`: `"NOISE_CLOSE"`
- Case creation: No case created.
- IP blocking: Not performed.
- Action log: Single `ActionLog` with `action_type="NOISE_CLOSE"`.

**Score 30-59: Temporary IP Block + Case (Medium Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"medium"`
- `PlaybookDecision.action`: `"TEMP_BLOCK_IP_AND_CASE"`
- Case creation: Case created with `case_status="NEW"`, `severity="medium"`.
- IP blocking: Temporary IP block (`ActionLog` with `action_type="TEMP_BLOCK_IP"`, `details.temporary=true`).
- Action log: Primary `ActionLog` with `action_type="TEMP_BLOCK_IP_AND_CASE"`.

**Score ≥ 60: IP Block + Notify Security + Case (High Risk)**
- `Alert.status`: Set to `"HANDLED"`
- `Alert.severity`: Set to `"high"`
- `PlaybookDecision.action`: `"BLOCK_IP_NOTIFY_AND_CASE"`
- Case creation: Case created with `case_status="NEW"`, `severity="high"`.
- IP blocking: Permanent IP block (`ActionLog` with `action_type="BLOCK_IP"`, `details.temporary=false`).
- Security notification: `ActionLog` with `action_type="NOTIFY_SECURITY"`.
- Analyst note: System note added summarizing attack details (IP, privileged accounts, failed attempts).
- Action log: Primary `ActionLog` with `action_type="BLOCK_IP_NOTIFY_AND_CASE"`.

**Implementation Module**: `src/autosoc/playbooks/brute_force.py`

---

## Common Patterns Across Playbooks

### Enrichment Pattern

All playbooks follow a consistent enrichment approach:
1. Extract required fields from `Alert.raw_data`.
2. Call utility functions for threat intelligence, baselines, GeoIP.
3. Compute flags and indicators.
4. Store enrichment in `Alert.enriched_data` and persist to database.

### Scoring Pattern

All playbooks use additive point-based scoring:
- Each condition contributes a fixed number of points.
- Conditions are independent (can stack).
- Total score is sum of all applicable condition points.
- Score breakdown is stored in decision metadata for transparency.

### Decision Pattern

All playbooks use tiered thresholds:
- **Low tier** (< lower threshold): Auto-close, no case.
- **Medium tier** (between thresholds): Case creation, analyst review.
- **High tier** (>= upper threshold): Case creation + automated response action (quarantine, isolate, block).

### Execution Pattern

All playbooks follow this execution sequence:
1. Extract score breakdown from decision metadata.
2. Create or update case if `needs_case=True`.
3. Execute automated actions if decision flags indicate (quarantine, isolate, block IP).
4. Update alert status, score, severity.
5. Log primary action in `ActionLog`.
6. Add analyst notes for high-risk cases.

### Error Handling

Playbooks gracefully handle missing data:
- Missing fields: Log warnings, use safe defaults (empty lists, None values).
- Missing utilities: Fallback to benign/default values (e.g., domain reputation = "benign" if TI client unavailable).
- Database errors: Rollback and log error, return None from `run_playbook_for_alert()`.
