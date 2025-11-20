"""
Phishing Email Playbook

This playbook handles phishing email alerts by enriching them with threat intelligence data,
scoring them based on multiple risk factors, and taking automated actions such as case creation
and email quarantine when appropriate.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from autosoc.models import ActionLog, Alert, Case
from autosoc.playbooks.base import BasePlaybook, JSONDict, PlaybookDecision, ScoreBreakdown

# Try to import services, but fall back to direct model creation if not available
try:
    from autosoc.services import action_service, case_service
except ImportError:
    action_service = None
    case_service = None

# Try to import threat intel client
try:
    from autosoc.utils import threat_intel_client
except ImportError:
    threat_intel_client = None

# Import new enrichment utilities
from autosoc.utils.email_security_client import (
    get_email_auth_results,
    get_reverse_dns,
    get_dns_records,
)
from autosoc.utils.whois_client import get_whois
from autosoc.utils.domaintools_client import get_domaintools_profile


class PhishingPlaybook(BasePlaybook):
    """
    Playbook for processing phishing email alerts.
    
    This playbook:
    1. Enriches alerts with domain reputation, age, and other indicators
    2. Scores alerts based on threat intelligence and email characteristics
    3. Decides on actions (auto-close, review, or quarantine)
    4. Executes decisions by creating cases and logging actions
    """
    
    alert_type: str = "phishing"
    
    # Brand impersonation keywords to detect in subject lines
    BRAND_KEYWORDS = ["Microsoft", "PayPal", "Bank", "Amazon", "Apple", "Google", "Netflix", "eBay"]
    
    # Dangerous file extensions that indicate potential malware
    DANGEROUS_EXTENSIONS = [".exe", ".js", ".vbs", ".scr", ".bat", ".ps1", ".com", ".pif", ".cmd"]
    
    def __init__(self, logger: Any = None) -> None:
        """Initialize the phishing playbook."""
        super().__init__(logger)
    
    def _extract_domain_from_email(self, email: str) -> Optional[str]:
        """Extract domain from an email address."""
        if not email or "@" not in email:
            return None
        parts = email.split("@")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        domain = parts[1].lower().strip()
        return domain if domain else None
    
    def _extract_domain_from_url(self, url: str) -> Optional[str]:
        """Extract domain from a URL string."""
        if not url:
            return None
        
        # Handle URLs with or without protocol
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path.split("/")[0]
            # Remove port if present
            domain = domain.split(":")[0]
            return domain.lower().strip() if domain else None
        except Exception:
            # Fallback: simple extraction
            if "://" in url:
                domain = url.split("://")[1].split("/")[0]
            else:
                domain = url.split("/")[0]
            domain = domain.split(":")[0]
            return domain.lower().strip() if domain else None
    
    def _extract_urls_from_body(self, body: str) -> List[str]:
        """Extract URLs from email body text using simple pattern matching."""
        if not body:
            return []
        
        urls = []
        # Look for http:// or https:// patterns
        pattern = r'https?://[^\s<>"\'\)]+'
        matches = re.findall(pattern, body, re.IGNORECASE)
        urls.extend(matches)
        
        # Also look for www. patterns (common in phishing)
        www_pattern = r'www\.[^\s<>"\'\)]+'
        www_matches = re.findall(www_pattern, body, re.IGNORECASE)
        urls.extend(www_matches)
        
        return urls
    
    def _check_domain_reputation(self, domain: str) -> Dict[str, Any]:
        """
        Check domain reputation using threat intel client.
        
        Returns a dict with at least a "reputation" key: "benign" | "suspicious" | "malicious"
        """
        if threat_intel_client and hasattr(threat_intel_client, "check_domain"):
            try:
                return threat_intel_client.check_domain(domain)
            except Exception:
                pass
        
        # Fallback: return benign if TI client not available
        return {"reputation": "benign"}
    
    def _get_domain_age(self, domain: str) -> int:
        """
        Get domain age in days using threat intel client.
        
        Returns the age in days as an integer.
        """
        if threat_intel_client and hasattr(threat_intel_client, "domain_age_days"):
            try:
                return threat_intel_client.domain_age_days(domain)
            except Exception:
                pass
        
        # Fallback: return a large age if TI client not available
        return 365
    
    def _is_known_bad_domain(self, domain: str) -> bool:
        """Check if domain is in known bad list."""
        result = self._check_domain_reputation(domain)
        reputation = result.get("reputation", "benign")
        return reputation in ("suspicious", "malicious")
    
    def enrich(self, alert: Alert, db: Session) -> JSONDict:
        """
        Enrich the raw alert data with threat intelligence and contextual information.
        
        Args:
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.
        
        Returns:
            A dictionary of enriched data.
        """
        raw_data = alert.raw_data or {}
        
        # Extract sender domain
        sender = raw_data.get("sender", "")
        sender_domain = self._extract_domain_from_email(sender)
        
        # Extract sender IP if available from email gateway data
        sender_ip = raw_data.get("sender_ip") or raw_data.get("source_ip") or None
        
        # Extract URL domains
        url_domains: List[str] = []
        
        # First, try to get URLs from the urls field
        urls = raw_data.get("urls", [])
        if isinstance(urls, list):
            for url in urls:
                if isinstance(url, str):
                    domain = self._extract_domain_from_url(url)
                    if domain:
                        url_domains.append(domain)
        
        # If no URLs found, try to extract from body
        if not url_domains:
            body = raw_data.get("body", "")
            if isinstance(body, str):
                extracted_urls = self._extract_urls_from_body(body)
                for url in extracted_urls:
                    domain = self._extract_domain_from_url(url)
                    if domain:
                        url_domains.append(domain)
        
        # Collect all unique domains (sender + URLs)
        all_domains = set()
        if sender_domain:
            all_domains.add(sender_domain)
        all_domains.update(url_domains)
        
        # Check domain reputation and age for all domains
        domains_reputation: Dict[str, str] = {}
        domains_age_days: Dict[str, int] = {}
        has_known_bad = False
        has_young_domain = False
        
        for domain in all_domains:
            reputation_result = self._check_domain_reputation(domain)
            reputation = reputation_result.get("reputation", "benign")
            domains_reputation[domain] = reputation
            
            age = self._get_domain_age(domain)
            domains_age_days[domain] = age
            
            if reputation in ("suspicious", "malicious"):
                has_known_bad = True
            
            if age < 30:
                has_young_domain = True
        
        # Check for brand impersonation in subject
        subject = raw_data.get("subject", "")
        is_brand_impersonation = False
        if isinstance(subject, str):
            subject_lower = subject.lower()
            for keyword in self.BRAND_KEYWORDS:
                if keyword.lower() in subject_lower:
                    is_brand_impersonation = True
                    break
        
        # Check recipients
        recipients = raw_data.get("recipients", [])
        if not recipients:
            # Fallback to singular recipient field
            recipient = raw_data.get("recipient")
            if recipient:
                recipients = [recipient]
        
        recipient_count = len(recipients) if isinstance(recipients, list) else 0
        has_multiple_internal_recipients = recipient_count > 2
        
        # Check for dangerous attachments
        attachments = raw_data.get("attachments", [])
        has_dangerous_attachment = False
        
        if isinstance(attachments, list):
            for attachment in attachments:
                if isinstance(attachment, dict):
                    filename = attachment.get("name") or attachment.get("filename", "")
                elif isinstance(attachment, str):
                    filename = attachment
                else:
                    continue
                
                if filename:
                    filename_lower = filename.lower()
                    for ext in self.DANGEROUS_EXTENSIONS:
                        if filename_lower.endswith(ext):
                            has_dangerous_attachment = True
                            break
                    
                    if has_dangerous_attachment:
                        break
        
        # Perform email security enrichment for sender domain
        email_auth = get_email_auth_results(sender_domain) if sender_domain else {}
        reverse_dns = get_reverse_dns(sender_ip) if sender_ip else {}
        dns_records = get_dns_records(sender_domain) if sender_domain else {}
        whois_data = get_whois(sender_domain) if sender_domain else {}
        domaintools_profile = get_domaintools_profile(sender_domain) if sender_domain else {}
        
        # Get domain age and reputation for sender domain
        # Use existing domain age and reputation data from the loop above
        domain_age_days = domains_age_days.get(sender_domain, 365) if sender_domain else 365
        domain_reputation = domains_reputation.get(sender_domain, "benign") if sender_domain else "benign"
        
        # Also get full TI data for sender domain using threat intel client
        if sender_domain and threat_intel_client and hasattr(threat_intel_client, "check_domain"):
            try:
                ti_data = threat_intel_client.check_domain(sender_domain)
            except Exception:
                ti_data = {"reputation": domain_reputation}
        else:
            ti_data = {"reputation": domain_reputation}
        
        # Build enrichment dictionary
        enrichment: JSONDict = {
            "sender_domain": sender_domain,
            "url_domains": list(url_domains),
            "all_domains": list(all_domains),
            "domains_reputation": domains_reputation,
            "domains_age_days": domains_age_days,
            "has_known_bad_domain": has_known_bad,
            "has_young_domain": has_young_domain,
            "is_brand_impersonation": is_brand_impersonation,
            "recipient_count": recipient_count,
            "has_multiple_internal_recipients": has_multiple_internal_recipients,
            "has_dangerous_attachment": has_dangerous_attachment,
            # New enrichment fields
            "domain_reputation": ti_data.get("reputation"),
            "domain_age_days": domain_age_days,
            "email_auth": email_auth,
            "reverse_dns": reverse_dns,
            "dns": dns_records,
            "whois": whois_data,
            "domaintools": domaintools_profile,
        }
        
        # Persist enrichment to alert
        alert.enriched_data = enrichment
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        return enrichment
    
    def score(self, enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
        """
        Calculate risk score based on enriched data.
        
        Args:
            enriched_data: The enriched data dictionary from enrich().
        
        Returns:
            A tuple (score, breakdown) where score is the total and breakdown
            maps condition descriptions to point contributions.
        """
        breakdown: ScoreBreakdown = {}
        
        # Domain in known bad list -> +80
        if enriched_data.get("has_known_bad_domain"):
            breakdown["known_bad_domain"] = 80
        
        # Domain age < 30 days -> +20
        if enriched_data.get("has_young_domain"):
            breakdown["young_domain"] = 20
        
        # Brand impersonation keyword in subject -> +20
        if enriched_data.get("is_brand_impersonation"):
            breakdown["brand_impersonation"] = 20
        
        # Multiple internal recipients -> +10
        if enriched_data.get("has_multiple_internal_recipients"):
            breakdown["multiple_internal_recipients"] = 10
        
        # Dangerous attachment extension -> +20
        if enriched_data.get("has_dangerous_attachment"):
            breakdown["dangerous_attachment"] = 20
        
        # Calculate total score
        score = sum(breakdown.values())
        
        return score, breakdown
    
    def decide(self, score: int, enriched_data: JSONDict) -> PlaybookDecision:
        """
        Determine the action and severity based on score and context.
        
        Args:
            score: The numeric risk score.
            enriched_data: The enriched data dictionary.
        
        Returns:
            A PlaybookDecision dict indicating action, severity, etc.
        """
        if score < 20:
            # Auto-close as benign
            return {
                "action": "AUTO_CLOSE",
                "severity": "low",
                "needs_case": False,
                "auto_quarantine": False,
            }
        elif 20 <= score <= 59:
            # Review case (needs analyst investigation)
            return {
                "action": "REVIEW_CASE",
                "severity": "medium",
                "needs_case": True,
                "auto_quarantine": False,
            }
        else:
            # Score >= 60: High-risk phishing (auto-quarantine and case)
            return {
                "action": "QUARANTINE_AND_CASE",
                "severity": "high",
                "needs_case": True,
                "auto_quarantine": True,
            }
    
    def execute(self, decision: PlaybookDecision, alert: Alert, db: Session) -> JSONDict:
        """
        Execute the chosen decision (create case, log actions, update alert).
        
        Args:
            decision: The decision dictionary from decide().
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.
        
        Returns:
            A dictionary with execution details (e.g. {"case_id": 123}).
        """
        # Get score and breakdown from decision metadata (set by run_playbook)
        score_breakdown = decision.get("metadata", {}).get("score_breakdown", {})
        
        # Recalculate score for logging (sum of breakdown)
        score = sum(score_breakdown.values())
        
        # Create or get case if needed
        case = None
        if decision.get("needs_case"):
            # Check if case already exists for this alert
            case = alert.case
            
            if not case:
                # Try to use case_service if available
                if case_service and hasattr(case_service, "get_or_create_case_for_alert"):
                    try:
                        case = case_service.get_or_create_case_for_alert(
                            db, alert, decision["severity"]
                        )
                    except Exception:
                        pass
                
                # Fallback: create case directly
                if not case:
                    case = Case(
                        alert_id=alert.id,
                        severity=decision["severity"],
                        case_status="NEW",
                    )
                    db.add(case)
                    db.commit()
                    db.refresh(case)
            else:
                # Update existing case severity if needed
                if case.severity != decision["severity"]:
                    case.severity = decision["severity"]
                    db.add(case)
                    db.commit()
        
        # Handle auto-quarantine
        if decision.get("auto_quarantine"):
            # Try to use action_service if available
            if action_service and hasattr(action_service, "simulate_quarantine_email"):
                try:
                    action_service.simulate_quarantine_email(db, alert, case)
                except Exception:
                    # Fallback: log quarantine action directly
                    quarantine_action = ActionLog(
                        alert_id=alert.id,
                        case_id=case.id if case else None,
                        playbook="phishing",
                        action_type="QUARANTINE_EMAIL",
                        details={
                            "score": score,
                            "breakdown": score_breakdown,
                            "sender_domain": alert.enriched_data.get("sender_domain") if alert.enriched_data else None,
                        },
                    )
                    db.add(quarantine_action)
            else:
                # Fallback: log quarantine action directly
                quarantine_action = ActionLog(
                    alert_id=alert.id,
                    case_id=case.id if case else None,
                    playbook="phishing",
                    action_type="QUARANTINE_EMAIL",
                    details={
                        "score": score,
                        "breakdown": score_breakdown,
                        "sender_domain": alert.enriched_data.get("sender_domain") if alert.enriched_data else None,
                    },
                )
                db.add(quarantine_action)
            
            # Update case status to CONTAINED if case exists
            if case:
                case.case_status = "CONTAINED"
                db.add(case)
        
        # Update alert
        alert.score = score
        alert.severity = decision["severity"]
        
        # Set alert status based on decision
        if decision["action"] == "AUTO_CLOSE":
            alert.status = "HANDLED"
        elif decision["action"] == "QUARANTINE_AND_CASE":
            alert.status = "HANDLED"
        else:  # REVIEW_CASE
            alert.status = "IN_PROGRESS"
        
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        # Ensure case.id is available before adding notes
        if case and not case.id:
            db.refresh(case)
        
        # Add detailed analyst notes for cases
        enriched_data = alert.enriched_data or {}
        raw_data = alert.raw_data or {}
        if case and case.id and decision.get("needs_case"):
            sender_domain = enriched_data.get("sender_domain", "unknown")
            sender = enriched_data.get("sender", raw_data.get("sender", "unknown"))
            recipients = enriched_data.get("recipients", raw_data.get("recipients", []))
            urls = enriched_data.get("urls", raw_data.get("urls", []))[:5]  # Top 5 URLs
            attachments = enriched_data.get("attachments", raw_data.get("attachments", []))
            domain_age = enriched_data.get("domain_age_days", 365)
            brand_impersonation = enriched_data.get("is_brand_impersonation", False)
            has_bad_domain = enriched_data.get("has_known_bad_domain", False)
            has_dangerous_attachments = enriched_data.get("has_dangerous_attachments", False)
            
            if decision["action"] == "QUARANTINE_AND_CASE":
                note_text = (
                    f"HIGH-RISK PHISHING EMAIL DETECTED - QUARANTINED\n\n"
                    f"Sender: {sender}\n"
                    f"Sender Domain: {sender_domain}\n"
                    f"Recipients: {', '.join(recipients[:5])}{'...' if len(recipients) > 5 else ''}\n"
                    f"Subject: {raw_data.get('subject', 'unknown')}\n"
                    f"Suspicious URLs:\n"
                )
                for url in urls:
                    note_text += f"  - {url}\n"
                
                if attachments:
                    note_text += f"Suspicious Attachments:\n"
                    for att in attachments[:3]:
                        note_text += f"  - {att.get('filename', 'unknown')} (hash: {att.get('hash', 'unknown')[:16]}...)\n"
                
                note_text += (
                    f"Threat Indicators:\n"
                    f"  - Domain Reputation: {'MALICIOUS' if has_bad_domain else 'SUSPICIOUS' if score >= 40 else 'UNKNOWN'}\n"
                    f"  - Domain Age: {domain_age} days ({'YOUNG DOMAIN' if domain_age < 30 else 'ESTABLISHED'})\n"
                    f"  - Brand Impersonation: {'Yes' if brand_impersonation else 'No'}\n"
                    f"  - Dangerous Attachments: {'Yes' if has_dangerous_attachments else 'No'}\n"
                    f"  - Risk Score: {score} (HIGH)\n\n"
                    f"AUTOMATED ACTIONS TAKEN:\n"
                    f"1. Email quarantined and removed from inboxes\n"
                    f"2. Case created for investigation\n\n"
                    f"RECOMMENDATIONS:\n"
                    f"1. Review email content and attachments in sandbox\n"
                    f"2. Check if any recipients clicked links or opened attachments\n"
                    f"3. Block sender domain and IP addresses\n"
                    f"4. Scan recipients' devices for malware\n"
                    f"5. Review email gateway logs for similar messages\n"
                    f"6. Update email security rules to block similar patterns"
                )
            elif decision["action"] == "REVIEW_CASE":
                note_text = (
                    f"PHISHING EMAIL DETECTED - Analyst Review Required\n\n"
                    f"Sender: {sender}\n"
                    f"Sender Domain: {sender_domain}\n"
                    f"Recipients: {', '.join(recipients[:5])}{'...' if len(recipients) > 5 else ''}\n"
                    f"Subject: {raw_data.get('subject', 'unknown')}\n"
                )
                if urls:
                    note_text += f"Suspicious URLs:\n"
                    for url in urls:
                        note_text += f"  - {url}\n"
                
                if attachments:
                    note_text += f"Attachments:\n"
                    for att in attachments[:3]:
                        note_text += f"  - {att.get('filename', 'unknown')}\n"
                
                note_text += (
                    f"Threat Indicators:\n"
                    f"  - Domain Reputation: {'MALICIOUS' if has_bad_domain else 'SUSPICIOUS' if score >= 40 else 'UNKNOWN'}\n"
                    f"  - Domain Age: {domain_age} days\n"
                    f"  - Brand Impersonation: {'Yes' if brand_impersonation else 'No'}\n"
                    f"  - Risk Score: {score}\n\n"
                    f"RECOMMENDATION: Review email content and determine if additional actions are required. "
                    f"Check recipient behavior and consider blocking sender if confirmed malicious."
                )
            
            if case_service and hasattr(case_service, "add_note"):
                try:
                    case_service.add_note(db, case, author="system", note=note_text)
                except Exception:
                    from autosoc.models import AnalystNote
                    note = AnalystNote(case_id=case.id, author="system", note=note_text)
                    db.add(note)
            else:
                from autosoc.models import AnalystNote
                note = AnalystNote(case_id=case.id, author="system", note=note_text)
                db.add(note)
        
        # Log the main playbook action
        action_log = ActionLog(
            alert_id=alert.id,
            case_id=case.id if case else None,
            playbook="phishing",
            action_type=decision["action"],
            details={
                "score": score,
                "breakdown": score_breakdown,
                "sender_domain": enriched_data.get("sender_domain"),
                "url_domains": enriched_data.get("url_domains", [])[:3],  # Top 3 for brevity
                "has_known_bad_domain": enriched_data.get("has_known_bad_domain"),
                "is_brand_impersonation": enriched_data.get("is_brand_impersonation"),
            },
        )
        db.add(action_log)
        db.commit()
        
        # Return execution summary
        return {
            "alert_id": alert.id,
            "case_id": case.id if case else None,
            "score": score,
            "severity": decision["severity"],
            "decision": decision,
        }

