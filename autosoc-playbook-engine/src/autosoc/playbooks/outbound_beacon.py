"""
Outbound Beaconing Playbook

This playbook handles outbound beaconing alerts that may represent potential C2 (command and control)
traffic. It uses mock threat intelligence and host baselines to enrich alerts and drive automated
response actions such as monitoring, case creation, and host isolation.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from autosoc.models import ActionLog, Alert, Case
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
    from autosoc.utils import threat_intel_client
except ImportError:
    threat_intel_client = None

# Try to import asset baseline
try:
    from autosoc.utils import asset_baseline
except ImportError:
    asset_baseline = None


class OutboundBeaconPlaybook(BasePlaybook):
    """
    Playbook for processing outbound beaconing alerts.
    
    This playbook:
    1. Enriches alerts with threat intelligence (IP/domain reputation) and host baseline information
    2. Scores alerts based on known C2 destinations, connection frequency, host criticality, and process characteristics
    3. Decides on actions (monitor, create case, or isolate host)
    4. Executes decisions by creating cases and logging actions
    """
    
    alert_type: str = "outbound_beacon"
    
    # Suspicious process names that are commonly abused for C2 communication
    SUSPICIOUS_PROCESS_NAMES = ["svchost.exe", "rundll32.exe", "powershell.exe", "wscript.exe", "cscript.exe"]
    
    # Suspicious path indicators
    SUSPICIOUS_PATH_INDICATORS = ["AppData\\Roaming", "AppData\\Local\\Temp", "/tmp/", "/var/tmp/"]
    
    def __init__(self, logger: Any = None) -> None:
        """Initialize the outbound beacon playbook."""
        super().__init__(logger)
    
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
    
    def _check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Check IP reputation using threat intel client.
        
        Returns a dict with at least a "reputation" key: "benign" | "suspicious" | "malicious"
        """
        if threat_intel_client and hasattr(threat_intel_client, "check_ip"):
            try:
                return threat_intel_client.check_ip(ip)
            except Exception:
                pass
        
        # Fallback: return benign if TI client not available
        return {"reputation": "benign"}
    
    def _is_known_c2_destination(self, ti_result: Dict[str, Any]) -> bool:
        """
        Determine if a destination is a known C2 based on threat intel results.
        
        Checks for malicious reputation or explicit C2 indicators.
        """
        reputation = ti_result.get("reputation", "benign")
        is_known_c2 = ti_result.get("is_known_c2", False)
        category = ti_result.get("category", "")
        
        return (
            reputation == "malicious" or
            is_known_c2 or
            "c2" in category.lower() or
            "command" in category.lower()
        )
    
    def _is_high_frequency_beacon(self, connections_count: int, time_window_minutes: int) -> bool:
        """
        Determine if connection pattern indicates beaconing behavior.
        
        Beaconing is characterized by frequent, regular connections to the same destination.
        """
        if connections_count < 1 or time_window_minutes < 1:
            return False
        
        # High frequency: >= 50 connections OR >= 1 connection per minute
        return connections_count >= 50 or (connections_count / time_window_minutes) >= 1.0
    
    def _is_suspicious_process(self, process_name: Optional[str], process_path: Optional[str]) -> bool:
        """
        Determine if a process is suspicious based on name and path.
        
        Common system processes in unusual locations, or processes commonly abused for C2.
        """
        if not process_name:
            return False
        
        process_name_lower = process_name.lower()
        
        # Check for suspicious process names
        if process_name_lower in [p.lower() for p in self.SUSPICIOUS_PROCESS_NAMES]:
            # If process is in a suspicious location, it's definitely suspicious
            if process_path:
                process_path_lower = process_path.lower()
                for indicator in self.SUSPICIOUS_PATH_INDICATORS:
                    if indicator.lower() in process_path_lower:
                        return True
                # If it's one of these processes but not in system32 or similar, it's suspicious
                if "system32" not in process_path_lower and "syswow64" not in process_path_lower:
                    return True
        
        # Check for processes in suspicious paths
        if process_path:
            process_path_lower = process_path.lower()
            for indicator in self.SUSPICIOUS_PATH_INDICATORS:
                if indicator.lower() in process_path_lower:
                    return True
        
        return False
    
    def enrich(self, alert: Alert, db: Session) -> JSONDict:
        """
        Enrich the raw alert data with threat intelligence and host baseline information.
        
        This method enriches outbound-connection alerts with TI data to detect possible C2 beaconing.
        
        Args:
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.
        
        Returns:
            A dictionary of enriched data.
        """
        raw_data = alert.raw_data or {}
        
        # Extract relevant data from raw_data
        host_id = raw_data.get("host_id")
        dst_ip = raw_data.get("dst_ip")
        dst_domain = raw_data.get("dst_domain")
        dst_port = raw_data.get("dst_port")
        process_name = raw_data.get("process_name")
        process_path = raw_data.get("process_path")
        connections_count = raw_data.get("connections_count", 0)
        time_window_minutes = raw_data.get("time_window_minutes", 0)
        first_seen = raw_data.get("first_seen")
        last_seen = raw_data.get("last_seen")
        user_id = raw_data.get("user_id")
        
        # Threat intel lookups
        ti_domain = {}
        ti_ip = {}
        is_known_c2_destination = False
        
        if dst_domain:
            ti_domain = self._check_domain_reputation(dst_domain)
            is_known_c2_destination = self._is_known_c2_destination(ti_domain)
        
        if dst_ip:
            ti_ip = self._check_ip_reputation(dst_ip)
            # Check IP if domain check didn't find C2
            if not is_known_c2_destination:
                is_known_c2_destination = self._is_known_c2_destination(ti_ip)
        
        # Host baseline lookup
        host_profile = {}
        is_high_criticality_host = False
        
        if host_id and asset_baseline and hasattr(asset_baseline, "get_host_profile"):
            try:
                host_profile = asset_baseline.get_host_profile(host_id) or {}
                criticality = host_profile.get("criticality", "low")
                is_high_criticality_host = criticality == "high"
            except Exception:
                pass
        
        # Process suspiciousness check
        is_suspicious_process = self._is_suspicious_process(process_name, process_path)
        
        # High frequency beacon check
        is_high_frequency_beacon = self._is_high_frequency_beacon(connections_count, time_window_minutes)
        
        # Build enriched data dictionary
        enriched: JSONDict = {
            # Original raw fields
            "host_id": host_id,
            "dst_ip": dst_ip,
            "dst_domain": dst_domain,
            "dst_port": dst_port,
            "process_name": process_name,
            "process_path": process_path,
            "connections_count": connections_count,
            "time_window_minutes": time_window_minutes,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "user_id": user_id,
            # Threat intel results
            "ti_domain": ti_domain,
            "ti_ip": ti_ip,
            # Host profile
            "host_profile": host_profile,
            # Computed flags
            "is_known_c2_destination": is_known_c2_destination,
            "is_high_frequency_beacon": is_high_frequency_beacon,
            "is_high_criticality_host": is_high_criticality_host,
            "is_suspicious_process": is_suspicious_process,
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
        - Known C2 destination (IP/domain in known C2 list): +70 points
        - High connection frequency (beacon pattern): +20 points
        - High criticality host (server/DC): +20 points
        - Suspicious process name/path: +10 points
        
        Args:
            enriched_data: The enriched data dictionary from enrich().
        
        Returns:
            A tuple (score, breakdown) where score is the total and breakdown
            maps condition descriptions to point contributions.
        """
        breakdown: ScoreBreakdown = {}
        
        # Known C2 destination: +70
        if enriched_data.get("is_known_c2_destination"):
            breakdown["known_bad_destination"] = 70
        
        # High connection frequency: +20
        if enriched_data.get("is_high_frequency_beacon"):
            breakdown["high_connection_frequency"] = 20
        
        # High criticality host: +20
        if enriched_data.get("is_high_criticality_host"):
            breakdown["high_criticality_host"] = 20
        
        # Suspicious process: +10
        if enriched_data.get("is_suspicious_process"):
            breakdown["suspicious_process"] = 10
        
        # Calculate total score
        score = sum(breakdown.values())
        
        return score, breakdown
    
    def decide(self, score: int, enriched_data: JSONDict) -> PlaybookDecision:
        """
        Determine the action and severity based on score and context.
        
        Decision thresholds:
        - < 30: Monitor only (low severity)
        - 30-69: Create case + analyst review (high severity)
        - >= 70: Auto-isolate host + urgent case (critical severity)
        
        Args:
            score: The numeric risk score.
            enriched_data: The enriched data dictionary.
        
        Returns:
            A PlaybookDecision dict indicating action, severity, etc.
        """
        if score < 30:
            # Monitor only - no case creation
            decision: PlaybookDecision = {
                "action": "MONITOR",
                "severity": "low",
                "needs_case": False,
                "auto_isolate_host": False,
            }
        elif 30 <= score <= 69:
            # Create case + analyst review
            decision = {
                "action": "CREATE_CASE",
                "severity": "high",
                "needs_case": True,
                "auto_isolate_host": False,
            }
        else:
            # Score >= 70: Auto-isolate host + urgent case
            decision = {
                "action": "ISOLATE_HOST",
                "severity": "critical",
                "needs_case": True,
                "auto_isolate_host": True,
            }
        
        # Add metadata with reasoning
        factors = []
        if enriched_data.get("is_known_c2_destination"):
            factors.append("domain/IP in known C2 list")
        if enriched_data.get("is_high_frequency_beacon"):
            factors.append("high connection frequency")
        if enriched_data.get("is_high_criticality_host"):
            factors.append("high-criticality host")
        if enriched_data.get("is_suspicious_process"):
            factors.append("suspicious process")
        
        decision["metadata"] = {
            "reason": ", ".join(factors) if factors else "low risk indicators",
            "notes": self._generate_decision_notes(score, decision, factors),
        }
        
        return decision
    
    def _generate_decision_notes(self, score: int, decision: PlaybookDecision, factors: list[str]) -> str:
        """Generate human-readable notes explaining the decision."""
        action = decision["action"]
        severity = decision["severity"]
        factor_str = ", ".join(factors) if factors else "no significant risk factors"
        
        if action == "MONITOR":
            return f"Score {score} below threshold. Monitoring only ({factor_str})."
        elif action == "CREATE_CASE":
            return f"Score {score} indicates potential C2 activity. Case created for analyst review ({factor_str})."
        else:
            return f"Score {score} indicates high-risk C2 beaconing. Host isolation and urgent case created ({factor_str})."
    
    def execute(self, decision: PlaybookDecision, alert: Alert, db: Session) -> JSONDict:
        """
        Execute the chosen decision (update alert, create case, log actions, isolate host if needed).
        
        This method executes the playbook decision by updating alert status, creating cases,
        and logging response actions including host isolation for critical threats.
        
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
        
        # Update alert
        alert.score = score
        alert.severity = decision["severity"]
        
        # Set alert status based on decision
        if decision["action"] == "MONITOR":
            alert.status = "HANDLED"
        elif decision["action"] == "ISOLATE_HOST":
            alert.status = "HANDLED"
        else:  # CREATE_CASE
            alert.status = "IN_PROGRESS"
        
        # Update alert using service if available, otherwise directly
        if alert_service and hasattr(alert_service, "update_alert_status"):
            try:
                alert_service.update_alert_status(db, alert, alert.status)
            except Exception:
                pass
        
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        # Execute response actions based on decision
        enriched_data = alert.enriched_data or {}
        host_id = enriched_data.get("host_id")
        
        if decision["action"] == "MONITOR":
            # Log monitoring action
            monitor_action = ActionLog(
                alert_id=alert.id,
                case_id=case.id if case else None,
                playbook="outbound_beacon",
                action_type="MONITOR",
                details={
                    "score": score,
                    "breakdown": score_breakdown,
                    "reason": "Score below threshold, monitoring only",
                },
            )
            db.add(monitor_action)
        
        elif decision["action"] == "CREATE_CASE":
            # Log case creation action
            case_action = ActionLog(
                alert_id=alert.id,
                case_id=case.id if case else None,
                playbook="outbound_beacon",
                action_type="CASE_CREATED",
                details={
                    "score": score,
                    "breakdown": score_breakdown,
                    "reason": "Escalated for analyst review",
                    "host_id": host_id,
                    "dst_ip": enriched_data.get("dst_ip"),
                    "dst_domain": enriched_data.get("dst_domain"),
                },
            )
            db.add(case_action)
            
            # Add detailed analyst note
            if case and case.id:
                ti_domain = enriched_data.get("ti_domain", {})
                ti_ip = enriched_data.get("ti_ip", {})
                host_profile = enriched_data.get("host_profile", {})
                process_name = enriched_data.get("process_name", "unknown")
                process_path = enriched_data.get("process_path", "unknown")
                connections_count = enriched_data.get("connections_count", 0)
                time_window = enriched_data.get("time_window_minutes", 0)
                
                note_text = (
                    f"OUTBOUND BEACONING DETECTED - Analyst Review Required\n\n"
                    f"Host ID: {host_id}\n"
                    f"Host Type: {host_profile.get('host_type', 'unknown')}\n"
                    f"Host Criticality: {host_profile.get('criticality', 'unknown')}\n"
                    f"Destination IP: {enriched_data.get('dst_ip', 'unknown')}\n"
                    f"Destination Domain: {enriched_data.get('dst_domain', 'unknown')}\n"
                    f"Destination Port: {enriched_data.get('dst_port', 'unknown')}\n"
                    f"Process: {process_name} ({process_path})\n"
                    f"Connection Details:\n"
                    f"  - Total Connections: {connections_count}\n"
                    f"  - Time Window: {time_window} minutes\n"
                    f"  - First Seen: {enriched_data.get('first_seen', 'unknown')}\n"
                    f"  - Last Seen: {enriched_data.get('last_seen', 'unknown')}\n"
                    f"Threat Intelligence:\n"
                    f"  - Domain Reputation: {ti_domain.get('reputation', 'unknown')}\n"
                    f"  - IP Reputation: {ti_ip.get('reputation', 'unknown')}\n"
                    f"  - IP ASN Type: {ti_ip.get('asn_type', 'unknown')}\n"
                    f"Risk Indicators:\n"
                    f"  - Known C2 Destination: {'Yes' if enriched_data.get('is_known_c2_destination') else 'No'}\n"
                    f"  - High Frequency Beacon: {'Yes' if enriched_data.get('is_high_frequency_beacon') else 'No'}\n"
                    f"  - Suspicious Process: {'Yes' if enriched_data.get('is_suspicious_process') else 'No'}\n"
                    f"  - High Criticality Host: {'Yes' if enriched_data.get('is_high_criticality_host') else 'No'}\n"
                    f"Risk Score: {score}\n\n"
                    f"RECOMMENDATION: Investigate host for potential malware infection or C2 communication. "
                    f"Review process behavior, network traffic patterns, and recent file changes."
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
        
        elif decision["action"] == "ISOLATE_HOST":
            # Auto-isolate host
            if decision.get("auto_isolate_host") and host_id:
                # Try to use action_service if available
                if action_service and hasattr(action_service, "simulate_isolate_host"):
                    try:
                        action_service.simulate_isolate_host(
                            db, alert, case, details={
                                "host_id": host_id,
                                "reason": f"Critical C2 beaconing detected (score: {score})",
                                "score": score,
                                "breakdown": score_breakdown,
                            }
                        )
                    except Exception:
                        # Fallback: log isolation action directly
                        isolate_action = ActionLog(
                            alert_id=alert.id,
                            case_id=case.id if case else None,
                            playbook="outbound_beacon",
                            action_type="ISOLATE_HOST",
                            details={
                                "host_id": host_id,
                                "score": score,
                                "breakdown": score_breakdown,
                                "reason": f"Critical C2 beaconing detected (score: {score})",
                                "dst_ip": enriched_data.get("dst_ip"),
                                "dst_domain": enriched_data.get("dst_domain"),
                            },
                        )
                        db.add(isolate_action)
                else:
                    # Fallback: log isolation action directly
                    isolate_action = ActionLog(
                        alert_id=alert.id,
                        case_id=case.id if case else None,
                        playbook="outbound_beacon",
                        action_type="ISOLATE_HOST",
                        details={
                            "host_id": host_id,
                            "score": score,
                            "breakdown": score_breakdown,
                            "reason": f"Critical C2 beaconing detected (score: {score})",
                            "dst_ip": enriched_data.get("dst_ip"),
                            "dst_domain": enriched_data.get("dst_domain"),
                        },
                    )
                    db.add(isolate_action)
            
            # Ensure case severity is critical
            if case and case.severity != "critical":
                case.severity = "critical"
                db.add(case)
            
            # Add detailed analyst note for critical cases
            if case and case.id:
                ti_domain = enriched_data.get("ti_domain", {})
                ti_ip = enriched_data.get("ti_ip", {})
                host_profile = enriched_data.get("host_profile", {})
                process_name = enriched_data.get("process_name", "unknown")
                process_path = enriched_data.get("process_path", "unknown")
                connections_count = enriched_data.get("connections_count", 0)
                time_window = enriched_data.get("time_window_minutes", 0)
                
                note_text = (
                    f"CRITICAL: OUTBOUND BEACONING - HOST ISOLATED\n\n"
                    f"Host ID: {host_id}\n"
                    f"Host Type: {host_profile.get('host_type', 'unknown')}\n"
                    f"Host Criticality: {host_profile.get('criticality', 'unknown')}\n"
                    f"Destination IP: {enriched_data.get('dst_ip', 'unknown')}\n"
                    f"Destination Domain: {enriched_data.get('dst_domain', 'unknown')}\n"
                    f"Destination Port: {enriched_data.get('dst_port', 'unknown')}\n"
                    f"Process: {process_name} ({process_path})\n"
                    f"Connection Details:\n"
                    f"  - Total Connections: {connections_count}\n"
                    f"  - Time Window: {time_window} minutes\n"
                    f"  - First Seen: {enriched_data.get('first_seen', 'unknown')}\n"
                    f"  - Last Seen: {enriched_data.get('last_seen', 'unknown')}\n"
                    f"Threat Intelligence:\n"
                    f"  - Domain Reputation: {ti_domain.get('reputation', 'unknown')}\n"
                    f"  - IP Reputation: {ti_ip.get('reputation', 'unknown')}\n"
                    f"  - IP ASN Type: {ti_ip.get('asn_type', 'unknown')}\n"
                    f"Risk Indicators:\n"
                    f"  - Known C2 Destination: {'Yes' if enriched_data.get('is_known_c2_destination') else 'No'}\n"
                    f"  - High Frequency Beacon: {'Yes' if enriched_data.get('is_high_frequency_beacon') else 'No'}\n"
                    f"  - Suspicious Process: {'Yes' if enriched_data.get('is_suspicious_process') else 'No'}\n"
                    f"  - High Criticality Host: {'Yes' if enriched_data.get('is_high_criticality_host') else 'No'}\n"
                    f"Risk Score: {score} (CRITICAL)\n\n"
                    f"AUTOMATED ACTIONS TAKEN:\n"
                    f"1. Host has been isolated from the network\n"
                    f"2. Case escalated to critical severity\n\n"
                    f"IMMEDIATE RECOMMENDATIONS:\n"
                    f"1. Review host for malware infection indicators\n"
                    f"2. Analyze process behavior and network traffic\n"
                    f"3. Check for lateral movement or data exfiltration\n"
                    f"4. Review recent file changes and registry modifications\n"
                    f"5. Collect forensic artifacts from the host\n"
                    f"6. Investigate if this is part of a broader campaign\n"
                    f"7. Notify incident response team"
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
            
            # Log urgent case action
            urgent_action = ActionLog(
                alert_id=alert.id,
                case_id=case.id if case else None,
                playbook="outbound_beacon",
                action_type="URGENT_CASE",
                details={
                    "score": score,
                    "breakdown": score_breakdown,
                    "reason": "Critical threat - host isolated and urgent case created",
                },
            )
            db.add(urgent_action)
        
        db.commit()
        
        # Return execution summary
        return {
            "alert_id": alert.id,
            "case_id": case.id if case else None,
            "action": decision["action"],
            "severity": decision["severity"],
            "score": score,
        }

