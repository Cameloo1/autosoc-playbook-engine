from __future__ import annotations
from typing import Any, Dict, Tuple

"""
This file contains shared scoring helpers for all playbooks.
Each function returns a numeric score + a transparent breakdown dictionary.
"""

# Attempt to import types from base, or redefine if not available to allow standalone usage
try:
    from autosoc.playbooks.base import JSONDict, ScoreBreakdown
except ImportError:
    JSONDict = Dict[str, Any]
    ScoreBreakdown = Dict[str, int]

def sum_score(breakdown: ScoreBreakdown) -> int:
    """
    Utility to sum all point contributions in a ScoreBreakdown.
    """
    return sum(breakdown.values())

def calculate_phishing_score(enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
    """
    Calculate risk score for Phishing alerts using domain reputation, domain age,
    content/context signals, and extended infrastructure indicators (SPF/DKIM/DMARC,
    DNS, WHOIS, DomainTools-style risk, reverse DNS).
    
    Returns total score and a breakdown of contributing factors.
    
    Base Conditions:
    - Domain in known bad list -> +80
    - Domain age < 30 days -> +20
    - Brand impersonation detected -> +20
    - Multiple internal recipients -> +10
    - Dangerous attachment type -> +20
    
    Extended Infrastructure Conditions:
    - SPF/DKIM/DMARC failures and policy violations
    - Missing SPF/DMARC records
    - WHOIS privacy protection
    - DomainTools risk score and phishing/malware hosting flags
    - Reverse DNS mismatch
    """
    breakdown: ScoreBreakdown = {}
    
    # Extract new enrichment fields with safe defaults
    email_auth = enriched_data.get("email_auth", {})
    dns = enriched_data.get("dns", {})
    whois = enriched_data.get("whois", {})
    domaintools = enriched_data.get("domaintools", {})
    reverse_dns = enriched_data.get("reverse_dns", {})
    
    # ============================================================
    # Base reputation & age
    # ============================================================
    
    # Known bad domain (check both field names for compatibility)
    if enriched_data.get("is_known_bad_domain") or enriched_data.get("has_known_bad_domain"):
        breakdown["known_bad_domain"] = 80
        
    # Domain age (check both direct field and has_young_domain flag)
    domain_age = enriched_data.get("domain_age_days")
    if isinstance(domain_age, (int, float)) and domain_age < 30:
        breakdown["newly_registered_domain"] = 20
    elif enriched_data.get("has_young_domain"):
        breakdown["newly_registered_domain"] = 20
        
    # ============================================================
    # Email content & recipients
    # ============================================================
    
    if enriched_data.get("is_brand_impersonation"):
        breakdown["brand_impersonation"] = 20
        
    # Check both recipient_count_internal and has_multiple_internal_recipients for compatibility
    recipient_count = enriched_data.get("recipient_count_internal") or enriched_data.get("recipient_count", 0)
    if isinstance(recipient_count, int) and recipient_count > 1:
        breakdown["multiple_recipients"] = 10
    elif enriched_data.get("has_multiple_internal_recipients"):
        breakdown["multiple_recipients"] = 10

    if enriched_data.get("has_dangerous_attachment"):
        breakdown["dangerous_attachment"] = 20
    
    # ============================================================
    # Email auth & DNS
    # ============================================================
    
    # SPF failure
    if email_auth.get("spf_pass") is False:
        breakdown["spf_failed"] = breakdown.get("spf_failed", 0) + 10
        
    # DKIM failure
    if email_auth.get("dkim_pass") is False:
        breakdown["dkim_failed"] = breakdown.get("dkim_failed", 0) + 10
        
    # DMARC failure
    if email_auth.get("dmarc_pass") is False:
        breakdown["dmarc_failed"] = breakdown.get("dmarc_failed", 0) + 15
        
    # DMARC policy violation (policy is quarantine/reject but DMARC failed)
    if email_auth.get("policy") in {"quarantine", "reject"} and email_auth.get("dmarc_pass") is False:
        breakdown["dmarc_policy_violation"] = breakdown.get("dmarc_policy_violation", 0) + 15
    
    # Missing SPF record (only penalize if dns data exists and explicitly shows missing)
    if dns and dns.get("spf_record_present") is False:
        breakdown["spf_record_missing"] = 5
        
    # Missing DMARC record (only penalize if dns data exists and explicitly shows missing)
    if dns and dns.get("dmarc_record_present") is False:
        breakdown["dmarc_record_missing"] = 5
    
    # ============================================================
    # WHOIS & infrastructure
    # ============================================================
    
    # WHOIS privacy protection (small signal, separate from domain age)
    if whois.get("is_privacy_protected"):
        breakdown["whois_privacy_protection"] = 5
    
    # ============================================================
    # DomainTools-style risk
    # ============================================================
    
    dt_score = domaintools.get("risk_score", 0)
    if isinstance(dt_score, (int, float)):
        if dt_score >= 80:
            breakdown["domaintools_high_risk"] = 30
        elif dt_score >= 60:
            breakdown["domaintools_medium_risk"] = 20
    
    # Phishing hosting flag
    if domaintools.get("is_phishing_hosting"):
        breakdown["domaintools_phishing_host"] = 30
        
    # Malware hosting flag
    if domaintools.get("is_malware_hosting"):
        breakdown["domaintools_malware_host"] = 30
    
    # ============================================================
    # Reverse DNS mismatch
    # ============================================================
    
    if reverse_dns and reverse_dns.get("matches_sender_domain") is False:
        breakdown["reverse_dns_mismatch"] = 10
        
    return sum_score(breakdown), breakdown

def calculate_impossible_travel_score(enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
    """
    Calculate risk score for Impossible Travel alerts.

    Conditions:
    - New country for user -> +30
    - Impossible travel based on distance and time -> +40
    - Source ASN type is vpn or hosting -> +20
    - New device / user-agent -> +10
    """
    breakdown: ScoreBreakdown = {}
    
    if enriched_data.get("is_new_country"):
        breakdown["new_country"] = 30
        
    if enriched_data.get("is_impossible_travel"):
        breakdown["impossible_travel_physics"] = 40
        
    asn_type = enriched_data.get("asn_type")
    if isinstance(asn_type, str) and asn_type.lower() in ("vpn", "hosting"):
        breakdown["suspicious_asn_type"] = 20
        
    if enriched_data.get("is_new_device"):
        breakdown["new_device"] = 10
        
    return sum_score(breakdown), breakdown

def calculate_outbound_beacon_score(enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
    """
    Calculate risk score for Outbound Beacon alerts.

    Conditions:
    - IP/domain in known C2 list -> +70
    - High connection frequency / beacon pattern -> +20
    - Host criticality is high -> +20
    - Suspicious process name/path -> +10
    """
    breakdown: ScoreBreakdown = {}
    
    if enriched_data.get("is_known_c2"):
        breakdown["known_c2_ip_domain"] = 70
        
    if enriched_data.get("is_beacon_pattern"):
        breakdown["beaconing_traffic_pattern"] = 20
        
    criticality = enriched_data.get("host_criticality")
    if isinstance(criticality, str) and criticality.lower() == "high":
        breakdown["high_criticality_host"] = 20
    
    if enriched_data.get("is_suspicious_process"):
        breakdown["suspicious_process"] = 10
        
    return sum_score(breakdown), breakdown

def calculate_brute_force_score(enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
    """
    Calculate risk score for Brute Force alerts.

    Conditions:
    - Same IP targeting many accounts -> +40
    - Many failed attempts in short window -> +30
    - Targets include privileged accounts -> +20
    - Source IP in threat list -> +20
    """
    breakdown: ScoreBreakdown = {}
    
    # Assuming "many accounts" > 5
    distinct_accounts = enriched_data.get("distinct_accounts_targeted", 0)
    if isinstance(distinct_accounts, int) and distinct_accounts > 5:
        breakdown["password_spray_pattern"] = 40
    
    # Assuming "many failed attempts" > 10
    failed_count = enriched_data.get("failed_attempts_count", 0)
    if isinstance(failed_count, int) and failed_count > 10:
        breakdown["high_failed_attempts"] = 30
        
    if enriched_data.get("has_privileged_targets"):
        breakdown["privileged_target"] = 20
        
    if enriched_data.get("is_known_bad_ip"):
        breakdown["source_in_threat_list"] = 20

    return sum_score(breakdown), breakdown

