# Demo Scenarios

This document describes realistic security scenarios designed to showcase how the AutoSOC playbook engine processes and responds to different types of security alerts. Each scenario links to specific JSON alert files in `examples/alerts/` and explains what you should expect to see in the system after running the playbooks.

These scenarios demonstrate both true positive detections (malicious activity correctly identified) and false positive handling (benign activity that should not trigger high-severity responses). After running the CLI demo flow (see README.md), you can inspect the results in the web dashboard and case views to see exactly how each alert was processed.

---

## Scenario 1: Malicious Phishing Campaign

**Alert File:** `examples/alerts/phishing_malicious_001.json`

### Alert Description

This alert represents a phishing email campaign targeting multiple internal employees. The email:
- Appears to come from a suspicious domain (`microsoft-account-reset.com`) that may match known-bad domains in threat intelligence
- Uses brand impersonation tactics (mimicking Microsoft)
- Contains urgent language ("Action Required", "account will be suspended")
- Includes malicious URLs pointing to the suspicious domain
- Contains potentially dangerous attachments (`.zip` and `.html` files)

### Expected System Behavior

1. **Enrichment:**
   - The phishing playbook extracts domains from sender and URLs
   - Threat intelligence lookup identifies the domain as malicious/suspicious
   - Domain age may be flagged as new (< 30 days)
   - Brand impersonation keywords detected in subject line

2. **Scoring:**
   - High risk score (likely 80+ points from known-bad domain, plus points for brand impersonation, multiple recipients, and dangerous attachments)
   - Severity assigned as "high" or "critical"

3. **Actions:**
   - Case is created with high severity
   - Action logs show email quarantine actions
   - Notification/ticket creation actions logged
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with high severity badge
- **`/cases`:** New case appears in the list with high severity
- **`/cases/{id}`:** Case detail page shows:
  - Full alert timeline
  - Enrichment data (domains, reputation, age)
  - Action logs (quarantine, ticket creation)
  - Score breakdown showing why this scored high

---

## Scenario 2: Benign Newsletter (Phishing False Positive Avoidance)

**Alert File:** `examples/alerts/phishing_benign_001.json`

### Alert Description

This alert represents a legitimate newsletter email from a trusted news source. The email:
- Comes from a reputable domain (`trusted-news.com`) not in threat intelligence blacklists
- Has a normal, non-urgent subject line
- Contains only safe URLs to the legitimate website
- Has no attachments

### Expected System Behavior

1. **Enrichment:**
   - Domain reputation check returns "benign"
   - No brand impersonation keywords detected
   - Domain age likely normal (established domain)

2. **Scoring:**
   - Low risk score (likely 0-10 points)
   - Severity assigned as "low"

3. **Actions:**
   - Alert auto-closed or marked as benign
   - No case created
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with low severity badge
- **`/cases`:** No case created for this alert
- **`/alerts`:** Alert entry shows low score and auto-close action

This scenario demonstrates that the system correctly filters out false positives and doesn't create unnecessary cases for benign emails.

---

## Scenario 3: True Impossible Travel (Real Account Compromise Detection)

**Alert File:** `examples/alerts/impossible_travel_true_positive_001.json`

### Alert Description

This alert indicates a user account login from a location that is geographically impossible given the previous login. The login:
- User `alice.chen` logged in from Moscow, Russia (IP: `185.220.100.123`)
- Previous login was from San Francisco, USA only 1 hour 45 minutes earlier
- The source IP may be associated with VPN or hosting ASNs (indicating proxy/VPN use)
- The geographic distance (approximately 9,000 km) cannot be traveled in the time window

### Expected System Behavior

1. **Enrichment:**
   - User baseline lookup shows previous login history
   - GeoIP lookup confirms Moscow location
   - Threat intelligence may flag IP as VPN/hosting ASN
   - Impossible travel calculation confirms the violation (distance too great for time window)

2. **Scoring:**
   - High risk score (likely 70+ points from new country, impossible travel, and VPN/hosting ASN)
   - Severity assigned as "high" or "critical"

3. **Actions:**
   - Case is created with high severity
   - Action logs show:
     - Account disable/recommendation
     - Password reset enforcement
     - User verification request
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with high severity badge
- **`/cases`:** New case appears in the list
- **`/cases/{id}`:** Case detail page shows:
  - Alert creation timestamp
  - Playbook decision and reasoning
  - Account response actions (disable, reset)
  - Geographic comparison (previous vs current location)
  - Time difference calculation

This scenario demonstrates how the system detects and responds to potential account compromise through impossible travel detection.

---

## Scenario 4: Near Miss Impossible Travel (False Positive Handled Correctly)

**Alert File:** `examples/alerts/impossible_travel_false_positive_001.json`

### Alert Description

This alert shows a login that might initially seem suspicious but is actually plausible. The login:
- User `bob.martinez` logged in from New York, USA
- Previous login was from Boston, USA (nearby location) over 30 hours earlier
- Both locations are in the same country and region
- Time window allows for legitimate travel

### Expected System Behavior

1. **Enrichment:**
   - User baseline shows known locations (both in USA)
   - GeoIP lookup confirms legitimate location
   - No VPN/hosting indicators
   - Distance and time are plausible for travel

2. **Scoring:**
   - Low to medium risk score (likely 10-30 points)
   - Severity assigned as "low" or "medium"

3. **Actions:**
   - Either no case created, or case created with "monitor" status only
   - Alert status changes to "HANDLED"
   - No aggressive actions taken

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with low/medium severity
- **`/cases`:** May show no case, or a low-priority monitoring case
- **`/cases/{id}`** (if case created): Shows monitoring decision rather than aggressive response

This scenario demonstrates that the system correctly distinguishes between truly impossible travel and legitimate user movement, avoiding false positives.

---

## Scenario 5: C2-Style Outbound Beaconing

**Alert File:** `examples/alerts/outbound_beacon_malicious_001.json`

### Alert Description

This alert indicates suspicious outbound network activity suggesting command-and-control (C2) communication. The activity:
- Host `WORKSTATION-ADMIN-007` (a potentially high-value endpoint) connecting to suspicious destination
- Destination IP/domain (`192.0.2.100` / `c2-server.evil-domain.com`) may match known C2 indicators in threat intelligence
- High connection frequency (247 connections in 90 minutes)
- Suspicious process name (`unknownapp.exe`)
- Process running from suspicious location (`AppData\Roaming`)

### Expected System Behavior

1. **Enrichment:**
   - Threat intelligence lookup identifies destination as malicious C2
   - Host baseline shows this is a high-criticality host (admin workstation)
   - Process name and path flagged as suspicious
   - High frequency beacon pattern detected

2. **Scoring:**
   - Very high risk score (likely 90+ points from known C2 destination, high-criticality host, suspicious process, and high frequency)
   - Severity assigned as "critical"

3. **Actions:**
   - Case is created with critical severity
   - Action logs show:
     - Host isolation action (EDR simulation)
     - Network block for the destination IP/domain
     - Process termination recommendation
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with critical severity badge
- **`/cases`:** Critical case appears at the top of the list
- **`/cases/{id}`:** Case detail page shows:
  - Alert with full network activity details
  - Threat intelligence enrichment (C2 indicators)
  - Host isolation action logs
  - Network block actions
  - Process investigation recommendations

This scenario demonstrates how the system detects and responds to potential malware C2 communication, especially on high-value assets.

---

## Scenario 6: Benign Background Traffic

**Alert File:** `examples/alerts/outbound_beacon_benign_001.json`

### Alert Description

This alert shows normal network activity that might initially trigger a beacon detection but is actually benign. The activity:
- Host `WORKSTATION-USER-042` connecting to Google DNS (`8.8.8.8`)
- Legitimate domain (`dns.google`)
- Moderate connection count (42 connections in 15 minutes)
- Known legitimate process (`chrome.exe`)
- Process running from standard installation path

### Expected System Behavior

1. **Enrichment:**
   - Threat intelligence lookup confirms destination is benign (Google DNS)
   - Process name is known legitimate application
   - Connection frequency is within normal range

2. **Scoring:**
   - Low risk score (likely 0-10 points)
   - Severity assigned as "low"

3. **Actions:**
   - Alert auto-closed or marked as benign
   - No case created
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with low severity
- **`/cases`:** No case created
- **`/alerts`:** Alert entry shows low score and auto-close decision

This scenario demonstrates that the system correctly filters out normal network activity and doesn't create false positives from legitimate application behavior.

---

## Scenario 7: Password Spray Attack

**Alert File:** `examples/alerts/brute_force_true_positive_001.json`

### Alert Description

This alert represents a password spray attack where a single source IP attempts to compromise multiple accounts. The attack:
- Source IP `203.0.113.50` targeting 12 different accounts
- Includes multiple privileged accounts (admin, svc_finance, domain_admin)
- High number of failed attempts (20 failures) in a very short time window (2 minutes)
- Pattern indicates automated attack (password spraying across many accounts)

### Expected System Behavior

1. **Enrichment:**
   - Aggregated statistics show:
     - 12 accounts targeted
     - 3 privileged accounts targeted
     - 20 total failed attempts
     - Very short time window (2 minutes)
   - Threat intelligence may flag source IP as malicious/suspicious

2. **Scoring:**
   - Very high risk score (likely 85+ points from multiple privileged targets, high failure count, short time window, and possible TI match)
   - Severity assigned as "critical"

3. **Actions:**
   - Case is created with critical severity
   - Action logs show:
     - Source IP blocked at firewall/network level
     - Notification sent to security team
     - Account lockout actions for targeted privileged accounts
     - Incident ticket creation
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with critical severity badge
- **`/cases`:** Critical case appears in the list
- **`/cases/{id}`:** Case detail page shows:
  - Full list of targeted accounts (highlighting privileged accounts)
  - Aggregated attack statistics
  - Network block actions
  - Account response actions
  - Threat intelligence enrichment

This scenario demonstrates how the system detects and responds to automated credential attacks, especially those targeting privileged accounts.

---

## Scenario 8: Login Noise

**Alert File:** `examples/alerts/brute_force_noise_001.json`

### Alert Description

This alert represents low-level failed login attempts that are likely noise rather than a serious attack. The activity:
- Source IP `198.51.100.75` targeting only 2 accounts
- Low number of failed attempts (3 failures)
- Long time window (30 minutes)
- No privileged accounts targeted
- Accounts targeted are common/noise accounts (`guest`, `test_user`)

### Expected System Behavior

1. **Enrichment:**
   - Aggregated statistics show:
     - Only 2 accounts targeted
     - 0 privileged accounts
     - Low failure count (3)
     - Long time window (30 minutes)
   - Threat intelligence likely shows benign or unknown reputation

2. **Scoring:**
   - Low risk score (likely 0-15 points)
   - Severity assigned as "low"

3. **Actions:**
   - Alert auto-closed or marked as noise
   - No case created (or low-priority monitoring case only)
   - Alert status changes to "HANDLED"

### Dashboard Views

- **`/dashboard`:** Alert appears as handled, with low severity
- **`/cases`:** No case created, or very low-priority monitoring case
- **`/alerts`:** Alert entry shows low score and noise classification

This scenario demonstrates that the system correctly filters out low-level noise and automated scanning attempts, focusing resources on real threats.

---

## Summary

These eight scenarios demonstrate the full range of playbook behaviors:

- **True Positives:** Scenarios 1, 3, 5, and 7 show the system correctly identifying and responding to malicious activity
- **False Positive Handling:** Scenarios 2, 4, 6, and 8 show the system correctly filtering out benign activity and noise

After running the demo flow (see README.md), you can:
1. Navigate to `/dashboard` to see a summary of all processed alerts
2. Browse `/cases` to see which alerts escalated to cases
3. Click on individual cases to see detailed timelines, enrichment data, and action logs
4. Compare the scores, severities, and actions across different scenarios to understand how the playbooks make decisions

This provides a complete picture of how the AutoSOC platform processes security alerts and automates response actions.

