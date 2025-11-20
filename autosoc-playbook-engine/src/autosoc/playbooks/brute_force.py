"""
Brute-force / Password Spray Playbook

This playbook handles brute-force and password spray attack alerts by enriching them with
aggregated statistics and threat intelligence data, scoring them based on multiple risk
factors, and taking automated actions such as IP blocking, case creation, and security
notifications when appropriate.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from autosoc.models import ActionLog, Alert, AnalystNote, Case
from autosoc.playbooks.base import BasePlaybook, JSONDict, PlaybookDecision, ScoreBreakdown

# Try to import services, but fall back to direct model creation if not available
try:
    from autosoc.services import action_service, alert_service, case_service
except ImportError:
    action_service = None
    alert_service = None
    case_service = None

# Try to import threat intel client
try:
    from autosoc.utils.threat_intel_client import check_ip
except ImportError:
    check_ip = None

# Try to import logger
try:
    from autosoc.logging_config import get_logger
except ImportError:
    import logging

    def get_logger(name: str):
        return logging.getLogger(name)


class BruteForcePlaybook(BasePlaybook):
    """
    Playbook for processing brute-force and password spray attack alerts.
    
    This playbook:
    1. Enriches alerts with aggregated statistics (attempts, accounts targeted, etc.) and threat intelligence
    2. Scores alerts based on password spray behavior, failed attempts, privileged accounts, and TI data
    3. Decides on actions (close, temporary block + case, or block + notify + case)
    4. Executes decisions by creating cases, blocking IPs, and logging actions
    """
    
    alert_type: str = "brute_force"
    
    # Privileged roles that indicate high-value targets
    PRIVILEGED_ROLES = {"admin", "service", "domain_admin", "root", "administrator"}
    
    def __init__(self, logger: Any = None) -> None:
        """Initialize the brute-force playbook."""
        super().__init__(logger)
        if not self.logger:
            self.logger = get_logger(__name__)
    
    def enrich(self, alert: Alert, db: Session) -> JSONDict:
        """
        Enrich the raw alert data with aggregated statistics and threat intelligence.
        
        This method computes aggregated metrics from the alert's raw_data, including:
        - Total attempts and accounts targeted
        - Privileged accounts targeted
        - Failed vs successful attempts
        - Threat intelligence lookup for source IP
        
        Args:
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.
        
        Returns:
            A dictionary of enriched data stored under the "brute_force" key.
        """
        raw_data = alert.raw_data or {}
        
        # Extract source IP
        src_ip = raw_data.get("src_ip", "")
        
        # Extract targeted accounts
        targeted_accounts = raw_data.get("targeted_accounts", [])
        if not isinstance(targeted_accounts, list):
            targeted_accounts = []
        
        # Initialize counters
        total_attempts = 0
        total_accounts_targeted = 0  # Count only valid accounts
        privileged_accounts_targeted = 0
        failed_attempts = 0
        successful_attempts = 0
        
        # Process each targeted account
        for account in targeted_accounts:
            if not isinstance(account, dict):
                continue
            
            # Count this as a valid targeted account
            total_accounts_targeted += 1
            
            # Check if account is privileged
            is_privileged = account.get("is_privileged", False)
            role = account.get("role", "").lower() if account.get("role") else ""
            
            if is_privileged or role in self.PRIVILEGED_ROLES:
                privileged_accounts_targeted += 1
            
            # Count attempts
            attempts = account.get("attempts", [])
            if not isinstance(attempts, list):
                continue
            
            for attempt in attempts:
                if not isinstance(attempt, dict):
                    continue
                
                total_attempts += 1
                result = attempt.get("result", "").lower()
                
                if result == "success":
                    successful_attempts += 1
                elif result == "fail":
                    failed_attempts += 1
        
        # Get time window
        window_seconds = raw_data.get("window_seconds", 300)
        
        # Check threat intelligence for source IP
        is_in_ti_blocklist = False
        if src_ip and check_ip:
            try:
                ti_result = check_ip(src_ip) or {}
                # Check if IP is in blocklist (malicious or suspicious reputation)
                reputation = ti_result.get("reputation", "benign")
                is_in_ti_blocklist = reputation in ("suspicious", "malicious")
                # Also check for explicit blocklist flag if present
                if not is_in_ti_blocklist:
                    is_in_ti_blocklist = ti_result.get("is_blocklisted", False)
            except Exception as e:
                self.logger.warning(f"Failed to check IP reputation for {src_ip}: {e}")
        
        # Build enriched data dictionary
        enriched = dict(alert.enriched_data or {})
        enriched["brute_force"] = {
            "total_attempts": total_attempts,
            "total_accounts_targeted": total_accounts_targeted,
            "privileged_accounts_targeted": privileged_accounts_targeted,
            "failed_attempts": failed_attempts,
            "successful_attempts": successful_attempts,
            "window_seconds": window_seconds,
            "is_in_ti_blocklist": is_in_ti_blocklist,
            "src_ip": src_ip,
        }
        
        # Persist enrichment to alert
        alert.enriched_data = enriched
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        return enriched
    
    def score(self, enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
        """
        Calculate risk score based on enriched data.
        
        Scoring model:
        - Many accounts targeted (>= 5): +40 points (password spray behavior)
        - Many failed attempts (>= 20) in short window: +30 points
        - Privileged accounts targeted (>= 1): +20 points
        - Source IP in threat intel blocklist: +20 points
        
        Args:
            enriched_data: The enriched data dictionary from enrich().
        
        Returns:
            A tuple (score, breakdown) where score is the total and breakdown
            maps condition descriptions to point contributions.
        """
        breakdown: ScoreBreakdown = {}
        
        # Extract brute_force enrichment data
        bf_data = enriched_data.get("brute_force", {})
        
        # Many accounts targeted (password spray): +40
        if bf_data.get("total_accounts_targeted", 0) >= 5:
            breakdown["many_accounts"] = 40
        
        # Many failed attempts in short window: +30
        failed_attempts = bf_data.get("failed_attempts", 0)
        if failed_attempts >= 20:
            breakdown["many_failed_attempts"] = 30
        
        # Privileged accounts targeted: +20
        if bf_data.get("privileged_accounts_targeted", 0) >= 1:
            breakdown["privileged_accounts"] = 20
        
        # Source IP in TI blocklist: +20
        if bf_data.get("is_in_ti_blocklist", False):
            breakdown["ip_in_ti_blocklist"] = 20
        
        # Calculate total score
        score = sum(breakdown.values())
        
        return score, breakdown
    
    def decide(self, score: int, enriched_data: JSONDict) -> PlaybookDecision:
        """
        Determine the action and severity based on score and context.
        
        Decision thresholds:
        - < 30: Close as noise (low severity, no case, no blocking)
        - 30-59: Temporary IP block + case (medium severity)
        - >= 60: IP block + notify security + case (high severity)
        
        Args:
            score: The numeric risk score.
            enriched_data: The enriched data dictionary.
        
        Returns:
            A PlaybookDecision dict indicating action, severity, etc.
        """
        bf_data = enriched_data.get("brute_force", {})
        src_ip = bf_data.get("src_ip", "")
        
        if score < 30:
            # Noise - auto-close
            decision: PlaybookDecision = {
                "action": "NOISE_CLOSE",
                "severity": "low",
                "needs_case": False,
                "auto_block_ip": False,
            }
            # Custom fields for this playbook
            decision["should_block_ip"] = False
            decision["notify_security"] = False
        elif 30 <= score <= 59:
            # Medium risk - temporary block + case
            decision = {
                "action": "TEMP_BLOCK_IP_AND_CASE",
                "severity": "medium",
                "needs_case": True,
                "auto_block_ip": True,
            }
            # Custom fields for this playbook
            decision["should_block_ip"] = True
            decision["notify_security"] = False
        else:
            # High risk - block + notify + case
            decision = {
                "action": "BLOCK_IP_NOTIFY_AND_CASE",
                "severity": "high",
                "needs_case": True,
                "auto_block_ip": True,
            }
            # Custom fields for this playbook
            decision["should_block_ip"] = True
            decision["notify_security"] = True
        
        # Generate reason for decision
        factors = []
        if bf_data.get("total_accounts_targeted", 0) >= 5:
            factors.append("password spray against multiple accounts")
        if bf_data.get("failed_attempts", 0) >= 20:
            factors.append("many failed attempts")
        if bf_data.get("privileged_accounts_targeted", 0) >= 1:
            factors.append("privileged accounts targeted")
        if bf_data.get("is_in_ti_blocklist", False):
            factors.append("TI-listed IP")
        
        reason = ", ".join(factors) if factors else "low risk indicators"
        if score >= 60:
            reason = f"High-risk password spray: {reason}"
        elif score >= 30:
            reason = f"Medium-risk brute-force: {reason}"
        else:
            reason = f"Low-risk activity: {reason}"
        
        # Add metadata with reasoning
        if "metadata" not in decision:
            decision["metadata"] = {}
        decision["metadata"]["reason"] = reason
        
        return decision
    
    def execute(self, decision: PlaybookDecision, alert: Alert, db: Session) -> JSONDict:
        """
        Execute the chosen decision (create case, block IP, notify security, update alert).
        
        This method executes the playbook decision by:
        1. Creating or attaching a case if needed
        2. Blocking the source IP (temporary or permanent) if required
        3. Notifying security for high-risk alerts
        4. Adding analyst notes for high-risk cases
        5. Updating alert status, severity, and score
        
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
        
        # Get enriched data
        enriched_data = alert.enriched_data or {}
        bf_data = enriched_data.get("brute_force", {})
        src_ip = bf_data.get("src_ip", "")
        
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
                    except Exception as e:
                        self.logger.warning(f"Failed to use case_service: {e}")
                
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
        
        # Handle IP blocking
        if decision.get("should_block_ip") and src_ip:
            temporary = score < 60  # Temporary for medium risk, permanent for high risk
            
            # Try to use action_service if available
            if action_service and hasattr(action_service, "simulate_block_ip"):
                try:
                    action_service.simulate_block_ip(db, alert, case, src_ip, temporary=temporary)
                except Exception as e:
                    self.logger.warning(f"Failed to use action_service.simulate_block_ip: {e}")
                    # Fallback: log block action directly
                    block_action = ActionLog(
                        alert_id=alert.id,
                        case_id=case.id if case else None,
                        playbook="brute_force",
                        action_type="TEMP_BLOCK_IP" if temporary else "BLOCK_IP",
                        details={
                            "ip": src_ip,
                            "temporary": temporary,
                            "score": score,
                            "breakdown": score_breakdown,
                            "reason": decision.get("metadata", {}).get("reason", "Brute-force attack detected"),
                        },
                    )
                    db.add(block_action)
            else:
                # Fallback: log block action directly
                block_action = ActionLog(
                    alert_id=alert.id,
                    case_id=case.id if case else None,
                    playbook="brute_force",
                    action_type="TEMP_BLOCK_IP" if temporary else "BLOCK_IP",
                    details={
                        "ip": src_ip,
                        "temporary": temporary,
                        "score": score,
                        "breakdown": score_breakdown,
                        "reason": decision.get("metadata", {}).get("reason", "Brute-force attack detected"),
                    },
                )
                db.add(block_action)
        
        # Handle security notification
        if decision.get("notify_security"):
            # Try to use action_service if available
            if action_service and hasattr(action_service, "log_action"):
                try:
                    action_service.log_action(
                        db,
                        alert,
                        case,
                        action_type="NOTIFY_SECURITY",
                        details={
                            "score": score,
                            "breakdown": score_breakdown,
                            "src_ip": src_ip,
                            "reason": decision.get("metadata", {}).get("reason", "High-risk brute-force attack"),
                        },
                    )
                except Exception:
                    # Fallback: log notification action directly
                    notify_action = ActionLog(
                        alert_id=alert.id,
                        case_id=case.id if case else None,
                        playbook="brute_force",
                        action_type="NOTIFY_SECURITY",
                        details={
                            "score": score,
                            "breakdown": score_breakdown,
                            "src_ip": src_ip,
                            "message": f"High-risk brute-force attack detected from {src_ip} (score: {score})",
                        },
                    )
                    db.add(notify_action)
            else:
                # Fallback: log notification action directly
                notify_action = ActionLog(
                    alert_id=alert.id,
                    case_id=case.id if case else None,
                    playbook="brute_force",
                    action_type="NOTIFY_SECURITY",
                    details={
                        "score": score,
                        "breakdown": score_breakdown,
                        "src_ip": src_ip,
                        "message": f"High-risk brute-force attack detected from {src_ip} (score: {score})",
                    },
                )
                db.add(notify_action)
        
        # Ensure case.id is available before adding notes
        if case and not case.id:
            db.refresh(case)
        
        # Add detailed analyst note for high-risk cases
        if score >= 60 and case and case.id:
            targeted_accounts = bf_data.get('targeted_accounts', [])
            privileged_count = bf_data.get('privileged_accounts_targeted', 0)
            total_accounts = bf_data.get('total_accounts_targeted', 0)
            failed_attempts = bf_data.get('failed_attempts', 0)
            time_window = bf_data.get('time_window_minutes', 0)
            method = bf_data.get('suspected_method', 'unknown')
            is_ti_listed = bf_data.get('is_in_ti_blocklist', False)
            
            note_text = (
                f"BRUTE-FORCE ATTACK DETECTED - HIGH RISK\n\n"
                f"Source IP: {src_ip}\n"
                f"{'⚠️ TI-LISTED MALICIOUS IP' if is_ti_listed else 'IP Reputation: Unknown'}\n"
                f"Attack Method: {method.upper()}\n"
                f"Time Window: {time_window} minutes\n\n"
                f"Attack Statistics:\n"
                f"  - Total Accounts Targeted: {total_accounts}\n"
                f"  - Privileged Accounts Targeted: {privileged_count}\n"
                f"  - Total Failed Attempts: {failed_attempts}\n"
                f"  - Average Attempts per Account: {failed_attempts / total_accounts if total_accounts > 0 else 0:.1f}\n\n"
            )
            
            if targeted_accounts:
                note_text += f"Targeted Accounts:\n"
                for acc in targeted_accounts[:10]:  # Top 10 accounts
                    username = acc.get('username', 'unknown')
                    is_priv = acc.get('is_privileged', False)
                    role = acc.get('role', 'unknown')
                    attempts = len(acc.get('attempts', []))
                    note_text += f"  - {username} ({role}, {'PRIVILEGED' if is_priv else 'Standard'}) - {attempts} attempts\n"
                if len(targeted_accounts) > 10:
                    note_text += f"  ... and {len(targeted_accounts) - 10} more accounts\n"
            
            note_text += (
                f"\nRisk Score: {score} (HIGH)\n"
                f"Risk Factors:\n"
                f"  - TI-Listed IP: {'Yes' if is_ti_listed else 'No'}\n"
                f"  - Privileged Accounts Targeted: {privileged_count}\n"
                f"  - High Volume Attack: {'Yes' if failed_attempts >= 20 else 'No'}\n"
                f"  - Password Spray Pattern: {'Yes' if method == 'password_spray' else 'No'}\n\n"
                f"AUTOMATED ACTIONS TAKEN:\n"
                f"1. Source IP has been blocked{' (permanent)' if score >= 80 else ' (temporary)'}\n"
                f"2. Security team has been notified\n"
                f"3. Case created for investigation\n\n"
                f"IMMEDIATE RECOMMENDATIONS:\n"
                f"1. Verify no successful logins occurred during the attack window\n"
                f"2. Review targeted accounts for suspicious activity\n"
                f"3. Force password resets for targeted privileged accounts\n"
                f"4. Enable MFA for all targeted accounts if not already enabled\n"
                f"5. Review firewall logs for similar attack patterns\n"
                f"6. Check if this IP is part of a larger campaign\n"
                f"7. Consider implementing rate limiting or CAPTCHA for login attempts"
            )
            
            # Try to use case_service if available
            if case_service and hasattr(case_service, "add_note"):
                try:
                    case_service.add_note(db, case, author="system", note=note_text)
                except Exception as e:
                    self.logger.warning(f"Failed to add note via case_service: {e}")
                    # Fallback: create note directly
                    if case.id:
                        note = AnalystNote(
                            case_id=case.id,
                            author="system",
                            note=note_text,
                        )
                        db.add(note)
            else:
                # Fallback: create note directly
                if case.id:
                    note = AnalystNote(
                        case_id=case.id,
                        author="system",
                        note=note_text,
                    )
                    db.add(note)
        
        # Update alert
        alert.score = score
        alert.severity = decision["severity"]
        
        # Set alert status based on decision
        if decision["action"] == "NOISE_CLOSE":
            alert.status = "HANDLED"
        elif decision["action"] in ("TEMP_BLOCK_IP_AND_CASE", "BLOCK_IP_NOTIFY_AND_CASE"):
            alert.status = "HANDLED"  # Automated response completed
        else:
            alert.status = "IN_PROGRESS"
        
        # Update alert using service if available
        if alert_service and hasattr(alert_service, "update_alert_status"):
            try:
                alert_service.update_alert_status(db, alert, alert.status)
            except Exception:
                pass
        
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        # Log the main playbook action
        main_action = ActionLog(
            alert_id=alert.id,
            case_id=case.id if case else None,
            playbook="brute_force",
            action_type=decision["action"],
            details={
                "score": score,
                "breakdown": score_breakdown,
                "src_ip": src_ip,
                "total_accounts_targeted": bf_data.get("total_accounts_targeted", 0),
                "privileged_accounts_targeted": bf_data.get("privileged_accounts_targeted", 0),
                "failed_attempts": bf_data.get("failed_attempts", 0),
                "successful_attempts": bf_data.get("successful_attempts", 0),
                "is_in_ti_blocklist": bf_data.get("is_in_ti_blocklist", False),
                "reason": decision.get("metadata", {}).get("reason", ""),
            },
        )
        db.add(main_action)
        db.commit()
        
        # Return execution summary
        return {
            "alert_id": alert.id,
            "case_id": case.id if case else None,
            "score": score,
            "severity": decision["severity"],
            "action": decision["action"],
        }

