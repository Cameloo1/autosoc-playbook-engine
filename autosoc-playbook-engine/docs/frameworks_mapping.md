# Framework Mapping: MITRE ATT&CK and CIS Controls

This document maps the AutoSOC Playbook Engine's playbooks and enrichment capabilities to industry-standard cybersecurity frameworks: **MITRE ATT&CK** and **CIS Controls**. This mapping demonstrates how the platform's detection and response capabilities align with established threat models and security best practices.

## Phishing Playbook – Framework Mapping

### MITRE ATT&CK Coverage

The enhanced phishing playbook with email authentication, DNS analysis, WHOIS enrichment, and DomainTools-style risk profiling provides comprehensive coverage for **T1566 - Phishing** and related techniques:

**Primary Technique: T1566 (Phishing)**
- **T1566.001 - Spearphishing Attachment**: Detected via dangerous attachment analysis and domain reputation checks.
- **T1566.002 - Spearphishing Link**: Detected via URL domain extraction, threat intel lookups, and DomainTools phishing hosting flags.
- **T1566.003 - Spearphishing via Service**: Detected via email authentication validation (SPF/DKIM/DMARC) and sender domain infrastructure analysis.

**Detection Improvements**:
- **Email Authentication Validation**: SPF, DKIM, and DMARC checks validate sender infrastructure legitimacy, helping differentiate between legitimate marketing emails and malicious phishing campaigns that often use unauthenticated or spoofed sender domains.
- **DNS and Reverse DNS Analysis**: DNS record presence checks (SPF, DMARC) and reverse DNS (PTR) validation identify infrastructure inconsistencies that indicate domain spoofing or compromised mail servers.
- **WHOIS and Domain Registration Analysis**: Domain creation dates, registrar information, and privacy protection status help identify newly registered domains used for short-lived phishing campaigns.
- **DomainTools-style Risk Profiling**: Risk scores, proximity indicators, and threat flags (phishing/malware hosting) provide reputation-based detection signals that complement traditional threat intelligence.

**Related Techniques**:
- **T1071.001 - Application Layer Protocol (Web Protocols)**: DNS analysis and domain reputation checks help identify malicious domains used for C2 or credential harvesting.
- **T1583.001 - Acquire Infrastructure (Domains)**: WHOIS analysis and domain age checks detect newly acquired infrastructure used for phishing campaigns.
- **T1566.004 - Spearphishing via Service (Cloud Accounts)**: Email authentication and DNS hygiene checks help identify compromised or misconfigured cloud email services used for phishing.

By combining SPF/DKIM/DMARC checks, DNS and reverse DNS analysis, WHOIS data, and DomainTools-style risk scores with traditional threat intel, the phishing playbook provides a layered, infrastructure-aware view of each email. This improves the accuracy of phishing detection (mitigating T1566), feeds higher-quality telemetry into audit logs (CIS 8), strengthens network and domain-based defenses (CIS 13), and generates richer incident records for response teams (CIS 16).

### CIS Controls Alignment

The phishing playbook's enrichment and detection capabilities align with multiple CIS Controls:

**CIS Control 8 – Audit Log Management**
- The playbook generates comprehensive enrichment data (email authentication results, DNS records, WHOIS information, domain risk profiles) that is stored in `Alert.enriched_data` and logged in `ActionLog` entries.
- This enriched telemetry provides detailed audit trails for email security events, enabling better forensic analysis and compliance reporting.
- Score breakdowns and decision rationale are captured in analyst notes and action logs, supporting audit requirements for security incident documentation.

**CIS Control 13 – Network Monitoring and Defense**
- DNS analysis (MX records, SPF/DMARC presence, reverse DNS) provides network-level visibility into email infrastructure and domain reputation.
- DomainTools-style risk profiling and threat intelligence lookups contribute to network-based detection by identifying malicious domains and infrastructure.
- The combination of DNS hygiene checks and domain reputation analysis strengthens network defenses by flagging suspicious sender infrastructure before emails reach end users.

**CIS Control 16 – Incident Response Management**
- The playbook's layered enrichment approach generates comprehensive incident records with clear evidence trails (email authentication status, DNS records, domain registration details, risk scores).
- Automated scoring and decision-making provide consistent, risk-based triage that helps incident response teams prioritize high-risk phishing cases.
- Rich enrichment data (WHOIS, DomainTools profiles, DNS analysis) provides context for incident responders to understand the threat actor's infrastructure and make informed containment decisions.
- Automated response actions (quarantine, case creation) ensure rapid containment of high-risk phishing emails, reducing the window of exposure.

### Summary Table

| Framework | Control/Technique | Phishing Playbook Coverage |
|-----------|------------------|---------------------------|
| **MITRE ATT&CK** | T1566 (Phishing) | Email authentication (SPF/DKIM/DMARC), DNS analysis, WHOIS, DomainTools risk profiling, traditional TI |
| **MITRE ATT&CK** | T1566.001 (Spearphishing Attachment) | Dangerous attachment detection, domain reputation checks |
| **MITRE ATT&CK** | T1566.002 (Spearphishing Link) | URL domain extraction, threat intel, DomainTools phishing hosting flags |
| **MITRE ATT&CK** | T1566.003 (Spearphishing via Service) | Email authentication validation, sender domain infrastructure analysis |
| **MITRE ATT&CK** | T1583.001 (Acquire Infrastructure) | WHOIS analysis, domain age checks for newly registered domains |
| **CIS Controls** | Control 8 (Audit Log Management) | Comprehensive enrichment data logging, score breakdowns, decision rationale in action logs |
| **CIS Controls** | Control 13 (Network Monitoring and Defense) | DNS analysis, domain reputation, network-level email infrastructure visibility |
| **CIS Controls** | Control 16 (Incident Response Management) | Rich incident records, automated triage, rapid containment actions |

**Key Differentiator**: The phishing playbook explicitly leverages **email authentication and DNS hygiene** as detection and triage signals, demonstrating enterprise-grade email security expertise that goes beyond simple reputation checks. This infrastructure-aware approach aligns with both MITRE ATT&CK's emphasis on infrastructure analysis (T1583) and CIS Control 13's network monitoring requirements.

---

## Impossible Travel Playbook – Framework Mapping

### MITRE ATT&CK Coverage

**Primary Technique: T1078 (Valid Accounts)**
- **T1078.003 - Cloud Accounts**: Detected via impossible travel calculations and user baseline comparisons for cloud identity providers.

**Related Techniques**:
- **T1078.001 - Default Accounts**: User baseline analysis helps identify unusual login patterns that may indicate default account compromise.
- **T1078.002 - Domain Accounts**: GeoIP and baseline comparisons detect suspicious domain account access patterns.

### CIS Controls Alignment

**CIS Control 6 - Access Control Management**
- User baseline comparisons and impossible travel detection help identify unauthorized account access.

**CIS Control 16 - Incident Response Management**
- Automated account lock/reset recommendations provide rapid response to potential account compromise.

---

## Outbound Beacon Playbook – Framework Mapping

### MITRE ATT&CK Coverage

**Primary Technique: T1071 (Application Layer Protocol)**
- **T1071.001 - Web Protocols**: Detected via outbound connection analysis and C2 destination identification.

**Related Techniques**:
- **T1043 - Commonly Used Port**: Destination port analysis in beaconing detection.
- **T1095 - Non-Application Layer Protocol**: Network flow analysis for beaconing patterns.

### CIS Controls Alignment

**CIS Control 13 - Network Monitoring and Defense**
- Beaconing pattern detection and C2 destination identification strengthen network monitoring capabilities.

**CIS Control 16 - Incident Response Management**
- Automated host isolation provides rapid containment of compromised endpoints.

---

## Brute-Force / Password Spray Playbook – Framework Mapping

### MITRE ATT&CK Coverage

**Primary Technique: T1110 (Brute Force)**
- **T1110.001 - Password Guessing**: Detected via failed login attempt aggregation.
- **T1110.003 - Password Spraying**: Detected via multiple account targeting analysis.

**Related Techniques**:
- **T1078 - Valid Accounts**: Privileged account targeting detection helps identify high-value targets.

### CIS Controls Alignment

**CIS Control 6 - Access Control Management**
- Password spray detection and privileged account targeting analysis help protect authentication systems.

**CIS Control 13 - Network Monitoring and Defense**
- IP reputation checks and attack pattern analysis strengthen network-based detection.

**CIS Control 16 - Incident Response Management**
- Automated IP blocking and security team notification provide rapid response to authentication attacks.

---

## Cross-Playbook Framework Benefits

### MITRE ATT&CK
- **Infrastructure Analysis**: WHOIS, DNS, and domain risk profiling across playbooks provide infrastructure-aware detection.
- **Layered Detection**: Multiple playbooks covering different attack vectors (email, authentication, network, credentials) provide comprehensive threat coverage.

### CIS Controls
- **Consistent Logging**: All playbooks generate structured enrichment data and action logs supporting CIS Control 8 (Audit Log Management).
- **Automated Response**: Risk-based decision-making and automated actions across playbooks support CIS Control 16 (Incident Response Management).
- **Network Visibility**: DNS analysis, IP reputation, and network flow analysis across playbooks strengthen CIS Control 13 (Network Monitoring and Defense).

The AutoSOC Playbook Engine's framework alignment demonstrates enterprise-grade security operations capabilities that integrate threat intelligence, infrastructure analysis, and automated response to provide comprehensive coverage of common attack techniques while supporting industry-standard security controls.

