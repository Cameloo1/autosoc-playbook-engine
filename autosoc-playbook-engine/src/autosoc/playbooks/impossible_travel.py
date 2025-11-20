"""
Impossible Travel Playbook

This playbook handles suspicious login alerts that may represent "impossible travel"
(logins from locations too far apart in too little time, logins from unusual countries,
or logins via VPN/hosting providers).

The playbook uses user baseline data, GeoIP information, and threat intelligence
to compute a risk score and determine appropriate actions.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from autosoc.models import ActionLog, Alert, Case
from autosoc.playbooks.base import BasePlaybook, JSONDict, PlaybookDecision, ScoreBreakdown

# Try to import services, but fall back to direct model creation if not available
try:
    from autosoc.services import action_service, case_service
except ImportError:
    action_service = None
    case_service = None

# Try to import scoring service
try:
    from autosoc.services.scoring_service import calculate_impossible_travel_score
except ImportError:
    calculate_impossible_travel_score = None

# Try to import utility functions
try:
    from autosoc.utils.user_baseline import get_user_baseline
except ImportError:
    get_user_baseline = None

try:
    from autosoc.utils.geoip_client import get_geo
except ImportError:
    get_geo = None

try:
    from autosoc.utils.threat_intel_client import check_ip
except ImportError:
    check_ip = None

# Try to import logger
try:
    from autosoc.logging_config import get_logger
except ImportError:
    import logging
    get_logger = logging.getLogger


class ImpossibleTravelPlaybook(BasePlaybook):
    """
    Playbook for processing impossible travel / suspicious login alerts.
    
    This playbook:
    1. Enriches alerts with user baseline, GeoIP, and threat intelligence data
    2. Scores alerts based on new country, impossible travel, VPN/hosting ASN, and new device
    3. Decides on actions (auto-close, verify with user, or lock/reset recommended)
    4. Executes decisions by creating cases and logging actions
    """
    
    alert_type: str = "impossible_travel"
    
    def __init__(self, logger: Any = None) -> None:
        """Initialize the impossible travel playbook."""
        super().__init__(logger)
        if self.logger is None:
            try:
                self.logger = get_logger(__name__)
            except Exception:
                import logging
                self.logger = logging.getLogger(__name__)
    
    def _parse_datetime(self, dt_str: Optional[str]) -> Optional[datetime]:
        """Parse ISO 8601 datetime string, handling various formats gracefully."""
        if not dt_str:
            return None
        
        try:
            # Try ISO format with Z
            if dt_str.endswith("Z"):
                dt_str = dt_str[:-1] + "+00:00"
            return datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            try:
                # Try common formats
                for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"]:
                    try:
                        return datetime.strptime(dt_str, fmt)
                    except ValueError:
                        continue
            except Exception:
                pass
        
        self.logger.warning(f"Could not parse datetime string: {dt_str}")
        return None
    
    def _calculate_distance_km(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """
        Calculate approximate distance between two points using Haversine formula.
        Returns distance in kilometers.
        """
        from math import radians, sin, cos, sqrt, atan2
        
        # Earth radius in kilometers
        R = 6371.0
        
        lat1_rad = radians(lat1)
        lon1_rad = radians(lon1)
        lat2_rad = radians(lat2)
        lon2_rad = radians(lon2)
        
        dlat = lat2_rad - lat1_rad
        dlon = lon2_rad - lon1_rad
        
        a = sin(dlat / 2)**2 + cos(lat1_rad) * cos(lat2_rad) * sin(dlon / 2)**2
        c = 2 * atan2(sqrt(a), sqrt(1 - a))
        
        return R * c
    
    def _check_impossible_travel(
        self,
        current_country: Optional[str],
        current_lat: Optional[float],
        current_lon: Optional[float],
        current_time: Optional[datetime],
        previous_country: Optional[str],
        previous_lat: Optional[float],
        previous_lon: Optional[float],
        previous_time: Optional[datetime],
    ) -> bool:
        """
        Determine if travel between two locations in the given time is impossible.
        
        Returns True if the travel appears physically impossible.
        """
        if not current_time or not previous_time:
            return False
        
        # Calculate time difference in hours
        time_diff = (current_time - previous_time).total_seconds() / 3600.0
        
        # If time difference is negative or zero, can't determine
        if time_diff <= 0:
            return False
        
        # If countries differ, check if travel is possible
        if current_country and previous_country and current_country != previous_country:
            # If we have coordinates, calculate distance
            if (current_lat is not None and current_lon is not None and
                previous_lat is not None and previous_lon is not None):
                distance_km = self._calculate_distance_km(
                    previous_lat, previous_lon, current_lat, current_lon
                )
                # Assume maximum realistic speed is ~1000 km/h (commercial aircraft)
                # Add buffer for airport time, etc.
                max_realistic_distance = time_diff * 1000
                if distance_km > max_realistic_distance:
                    return True
            else:
                # No coordinates, but different countries - if time is very short, flag it
                # If less than 2 hours between different countries, likely impossible
                if time_diff < 2.0:
                    return True
        
        # If same country but very far distance in short time
        if (current_lat is not None and current_lon is not None and
            previous_lat is not None and previous_lon is not None):
            distance_km = self._calculate_distance_km(
                previous_lat, previous_lon, current_lat, current_lon
            )
            # If distance > 5000 km in less than 1 hour, likely impossible
            if distance_km > 5000 and time_diff < 1.0:
                return True
        
        return False
    
    def enrich(self, alert: Alert, db: Session) -> JSONDict:
        """
        Enrich the raw alert data with user baseline, GeoIP, and threat intelligence.
        
        Args:
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.
        
        Returns:
            A dictionary of enriched data.
        """
        self.logger.info(f"Enriching impossible travel alert {alert.id}")
        
        raw_data = alert.raw_data or {}
        
        # Extract required fields (handle both formats from examples and requirements)
        user_id = raw_data.get("user_id") or raw_data.get("user")
        src_ip = raw_data.get("src_ip") or raw_data.get("source_ip")
        user_agent = raw_data.get("user_agent", "")
        login_time_str = raw_data.get("login_time") or raw_data.get("timestamp")
        previous_login_time_str = raw_data.get("previous_login_time") or raw_data.get("prev_timestamp")
        previous_login_ip = raw_data.get("previous_login_ip") or raw_data.get("prev_source_ip")
        
        # Validate required fields
        if not user_id:
            self.logger.warning(f"Missing user_id in alert {alert.id}, cannot enrich properly")
        if not src_ip:
            self.logger.warning(f"Missing src_ip in alert {alert.id}, cannot enrich properly")
        
        # Parse login times
        login_time = self._parse_datetime(login_time_str)
        previous_login_time = self._parse_datetime(previous_login_time_str)
        
        # Get user baseline
        baseline = {}
        known_countries = []
        known_devices = []
        last_login_info = {}
        
        if user_id and get_user_baseline:
            try:
                baseline = get_user_baseline(user_id) or {}
                known_countries = baseline.get("known_countries", [])
                known_devices = baseline.get("known_devices", [])
                last_login_info = baseline.get("last_login", {})
            except Exception as e:
                self.logger.warning(f"Failed to get user baseline for {user_id}: {e}")
        
        # If we don't have previous login from raw_data, try baseline
        if not previous_login_time and last_login_info:
            prev_time_str = last_login_info.get("time")
            if isinstance(prev_time_str, str):
                previous_login_time = self._parse_datetime(prev_time_str)
            elif isinstance(prev_time_str, datetime):
                previous_login_time = prev_time_str
        
        if not previous_login_ip and last_login_info:
            previous_login_ip = last_login_info.get("ip")
        
        # Get GeoIP information
        geo = {}
        current_country = None
        current_city = None
        current_lat = None
        current_lon = None
        
        if src_ip and get_geo:
            try:
                geo = get_geo(src_ip) or {}
                current_country = geo.get("country")
                current_city = geo.get("city")
                current_lat = geo.get("lat")
                current_lon = geo.get("lon")
            except Exception as e:
                self.logger.warning(f"Failed to get GeoIP for {src_ip}: {e}")
        
        # Get previous login GeoIP if we have previous IP
        previous_country = None
        previous_lat = None
        previous_lon = None
        
        if previous_login_ip and get_geo:
            try:
                prev_geo = get_geo(previous_login_ip) or {}
                previous_country = prev_geo.get("country")
                previous_lat = prev_geo.get("lat")
                previous_lon = prev_geo.get("lon")
            except Exception as e:
                self.logger.debug(f"Failed to get GeoIP for previous IP {previous_login_ip}: {e}")
        
        # Check for impossible travel
        impossible_travel = False
        if login_time and previous_login_time:
            impossible_travel = self._check_impossible_travel(
                current_country, current_lat, current_lon, login_time,
                previous_country, previous_lat, previous_lon, previous_login_time,
            )
        
        # Check IP reputation and ASN type
        ip_info = {}
        asn_type = None
        is_vpn_or_hosting = False
        
        if src_ip and check_ip:
            try:
                ip_info = check_ip(src_ip) or {}
                asn_type = ip_info.get("asn_type", "").lower() if ip_info.get("asn_type") else None
                is_vpn_or_hosting = asn_type in ("vpn", "hosting")
            except Exception as e:
                self.logger.warning(f"Failed to check IP reputation for {src_ip}: {e}")
        
        # Determine flags
        is_new_country_for_user = False
        if current_country and known_countries:
            is_new_country_for_user = current_country not in known_countries
        elif current_country and not known_countries:
            # If no baseline countries, treat as new (conservative approach)
            is_new_country_for_user = True
        
        is_new_device_for_user = False
        if user_agent and known_devices:
            is_new_device_for_user = user_agent not in known_devices
        elif user_agent and not known_devices:
            # If no baseline devices, treat as new (conservative approach)
            is_new_device_for_user = True
        
        # Build enrichment dictionary
        enrichment: JSONDict = {
            "user_id": user_id,
            "src_ip": src_ip,
            "user_agent": user_agent,
            "login_time": login_time.isoformat() if login_time else None,
            "previous_login_time": previous_login_time.isoformat() if previous_login_time else None,
            "previous_login_ip": previous_login_ip,
            "geo": geo,
            "baseline": {
                "known_countries": known_countries,
                "known_devices": known_devices,
                "last_login": last_login_info,
            },
            "is_new_country_for_user": is_new_country_for_user,
            "impossible_travel": impossible_travel,
            "is_vpn_or_hosting": is_vpn_or_hosting,
            "is_new_device_for_user": is_new_device_for_user,
            "asn_type": asn_type,
            "current_country": current_country,
            "current_city": current_city,
        }
        
        # Persist enrichment to alert
        alert.enriched_data = enrichment
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        self.logger.info(
            f"Enriched alert {alert.id}",
            extra={
                "alert_id": alert.id,
                "playbook": "impossible_travel",
                "is_new_country": is_new_country_for_user,
                "impossible_travel": impossible_travel,
                "is_vpn_or_hosting": is_vpn_or_hosting,
                "is_new_device": is_new_device_for_user,
            },
        )
        
        return enrichment
    
    def score(self, enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
        """
        Calculate risk score based on enriched data.
        
        Scoring model:
        - New country for user: +30 points
        - Distance/time implies impossible travel: +40 points
        - Source ASN is hosting/VPN provider: +20 points
        - New device / user-agent: +10 points
        
        Args:
            enriched_data: The enriched data dictionary from enrich().
        
        Returns:
            A tuple (score, breakdown) where score is the total and breakdown
            maps condition descriptions to point contributions.
        """
        breakdown: ScoreBreakdown = {}
        
        # New country for user: +30
        if enriched_data.get("is_new_country_for_user"):
            breakdown["new_country"] = 30
        
        # Impossible travel: +40
        if enriched_data.get("impossible_travel"):
            breakdown["impossible_travel"] = 40
        
        # VPN or hosting ASN: +20
        asn_type = enriched_data.get("asn_type")
        if isinstance(asn_type, str) and asn_type.lower() in ("vpn", "hosting"):
            breakdown["vpn_or_hosting"] = 20
        
        # New device: +10
        if enriched_data.get("is_new_device_for_user"):
            breakdown["new_device"] = 10
        
        # Calculate total score
        score = sum(breakdown.values())
        
        self.logger.debug(
            f"Scored impossible travel: {score} points",
            extra={"score": score, "breakdown": breakdown},
        )
        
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
        # Determine severity
        if score < 30:
            severity = "low"
        elif 30 <= score <= 59:
            severity = "medium"
        else:  # score >= 60
            severity = "high"
        
        # Determine action based on thresholds
        if score < 30:
            # Auto-close: risk below threshold
            decision: PlaybookDecision = {
                "action": "AUTO_CLOSE",
                "severity": severity,
                "needs_case": False,
            }
        elif 30 <= score <= 59:
            # Verify with user: moderate risk
            decision = {
                "action": "VERIFY_WITH_USER",
                "severity": severity,
                "needs_case": True,
            }
        else:  # score >= 60
            # Lock or reset recommended: high risk
            decision = {
                "action": "LOCK_OR_RESET_RECOMMENDED",
                "severity": severity,
                "needs_case": True,
            }
        
        # Add metadata
        decision["metadata"] = {
            "recommend_disable_account": score >= 60,
            "recommend_password_reset": score >= 60,
            "summary": self._generate_summary(score, enriched_data, decision),
        }
        
        self.logger.info(
            f"Decided on action: {decision['action']} (score: {score}, severity: {severity})",
            extra={
                "playbook": "impossible_travel",
                "action_type": decision["action"],
                "score": score,
                "severity": severity,
            },
        )
        
        return decision
    
    def _generate_summary(self, score: int, enriched_data: JSONDict, decision: PlaybookDecision) -> str:
        """Generate a human-readable summary of the decision."""
        action = decision["action"]
        severity = decision["severity"]
        
        factors = []
        if enriched_data.get("is_new_country_for_user"):
            factors.append("new country")
        if enriched_data.get("impossible_travel"):
            factors.append("impossible travel")
        if enriched_data.get("is_vpn_or_hosting"):
            factors.append("VPN/hosting ASN")
        if enriched_data.get("is_new_device_for_user"):
            factors.append("new device")
        
        factor_str = ", ".join(factors) if factors else "no significant factors"
        
        if action == "AUTO_CLOSE":
            return f"Risk score {score} below threshold. Treated as benign ({factor_str})."
        elif action == "VERIFY_WITH_USER":
            return f"Moderate risk (score: {score}). Verify recent login activity with user ({factor_str})."
        else:
            return f"High risk (score: {score}). Recommend account lock/reset and investigation ({factor_str})."
    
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
        self.logger.info(f"Executing decision for alert {alert.id}: {decision['action']}")
        
        # Get score and breakdown from decision metadata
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
                    
            # Ensure case.id is available after creation/refresh
            if case and not case.id:
                db.refresh(case)
            else:
                # Update existing case severity if needed
                if case.severity != decision["severity"]:
                    case.severity = decision["severity"]
                    db.add(case)
                    db.commit()
            
            # Ensure case.id is available before adding notes
            if case and not case.id:
                db.refresh(case)
            
            # Add detailed notes based on action
            enriched_data = alert.enriched_data or {}
            user_id = enriched_data.get("user_id", raw_data.get("user_id") or raw_data.get("user", "unknown"))
            src_ip = enriched_data.get("src_ip", raw_data.get("src_ip") or raw_data.get("source_ip", "unknown"))
            current_location = enriched_data.get("current_location", "unknown")
            previous_location = enriched_data.get("previous_location", "unknown")
            current_country = enriched_data.get("current_country", "unknown")
            previous_country = enriched_data.get("previous_country", "unknown")
            distance_km = enriched_data.get("distance_km", 0)
            time_diff_hours = enriched_data.get("time_diff_hours", 0)
            is_vpn_or_hosting = enriched_data.get("is_vpn_or_hosting", False)
            is_new_country = enriched_data.get("is_new_country_for_user", False)
            
            if decision["action"] == "VERIFY_WITH_USER" and case and case.id:
                note_text = (
                    f"IMPOSSIBLE TRAVEL DETECTED - Verification Required\n\n"
                    f"User: {user_id}\n"
                    f"Source IP: {src_ip}\n"
                    f"Current Location: {current_location} ({current_country})\n"
                    f"Previous Location: {previous_location} ({previous_country})\n"
                    f"Distance Traveled: {distance_km:.1f} km in {time_diff_hours:.2f} hours\n"
                    f"Risk Factors:\n"
                    f"  - VPN/Hosting ASN: {'Yes' if is_vpn_or_hosting else 'No'}\n"
                    f"  - New Country for User: {'Yes' if is_new_country else 'No'}\n"
                    f"  - Risk Score: {score}\n\n"
                    f"RECOMMENDATION: Contact user to verify recent login activity. "
                    f"Check if user was traveling or if this is a compromised account."
                )
                # Try to use case_service to add note
                if case_service and hasattr(case_service, "add_note"):
                    try:
                        case_service.add_note(db, case, author="system", note=note_text)
                    except Exception as e:
                        self.logger.warning(f"Failed to add note via case_service: {e}")
                        # Fallback: create note directly
                        from autosoc.models import AnalystNote
                        note = AnalystNote(case_id=case.id, author="system", note=note_text)
                        db.add(note)
                else:
                    # Fallback: create note directly
                    from autosoc.models import AnalystNote
                    note = AnalystNote(case_id=case.id, author="system", note=note_text)
                    db.add(note)
            
            elif decision["action"] == "LOCK_OR_RESET_RECOMMENDED" and case and case.id:
                note_text = (
                    f"CRITICAL: HIGH-RISK IMPOSSIBLE TRAVEL DETECTED\n\n"
                    f"User: {user_id}\n"
                    f"Source IP: {src_ip}\n"
                    f"Current Location: {current_location} ({current_country})\n"
                    f"Previous Location: {previous_location} ({previous_country})\n"
                    f"Distance Traveled: {distance_km:.1f} km in {time_diff_hours:.2f} hours\n"
                    f"Risk Factors:\n"
                    f"  - VPN/Hosting ASN: {'Yes' if is_vpn_or_hosting else 'No'}\n"
                    f"  - New Country for User: {'Yes' if is_new_country else 'No'}\n"
                    f"  - Impossible Travel Pattern: Yes\n"
                    f"  - Risk Score: {score} (HIGH)\n\n"
                    f"RECOMMENDED ACTIONS:\n"
                    f"1. Immediately lock user account\n"
                    f"2. Force password reset\n"
                    f"3. Review all recent account activity\n"
                    f"4. Check for unauthorized access to sensitive resources\n"
                    f"5. Contact user to verify account ownership\n"
                    f"6. Escalate to security team for investigation"
                )
                # Try to use case_service to add note
                if case_service and hasattr(case_service, "add_note"):
                    try:
                        case_service.add_note(db, case, author="system", note=note_text)
                    except Exception as e:
                        self.logger.warning(f"Failed to add note via case_service: {e}")
                        # Fallback: create note directly
                        from autosoc.models import AnalystNote
                        note = AnalystNote(case_id=case.id, author="system", note=note_text)
                        db.add(note)
                else:
                    # Fallback: create note directly
                    from autosoc.models import AnalystNote
                    note = AnalystNote(case_id=case.id, author="system", note=note_text)
                    db.add(note)
        
        # Update alert
        alert.score = score
        alert.severity = decision["severity"]
        
        # Set alert status based on decision
        if decision["action"] == "AUTO_CLOSE":
            alert.status = "HANDLED"
        elif decision["action"] == "LOCK_OR_RESET_RECOMMENDED":
            alert.status = "HANDLED"
        else:  # VERIFY_WITH_USER
            alert.status = "IN_PROGRESS"
        
        db.add(alert)
        db.commit()
        db.refresh(alert)
        
        # Log actions for high risk
        if score >= 60:
            # Log disable account recommendation
            disable_action = ActionLog(
                alert_id=alert.id,
                case_id=case.id if case else None,
                playbook="impossible_travel",
                action_type="DISABLE_ACCOUNT_RECOMMENDED",
                details={
                    "score": score,
                    "breakdown": score_breakdown,
                    "reason": "High risk score indicates potential account compromise",
                },
            )
            db.add(disable_action)
            
            # Log password reset recommendation
            reset_action = ActionLog(
                alert_id=alert.id,
                case_id=case.id if case else None,
                playbook="impossible_travel",
                action_type="PASSWORD_RESET_RECOMMENDED",
                details={
                    "score": score,
                    "breakdown": score_breakdown,
                    "reason": "High risk score indicates potential account compromise",
                },
            )
            db.add(reset_action)
            
            # Optionally simulate ticket creation
            if action_service and hasattr(action_service, "simulate_create_ticket"):
                try:
                    action_service.simulate_create_ticket(db, alert, case)
                except Exception:
                    pass
        
        # Log the main playbook action
        enriched_data = alert.enriched_data or {}
        action_log = ActionLog(
            alert_id=alert.id,
            case_id=case.id if case else None,
            playbook="impossible_travel",
            action_type=decision["action"],
            details={
                "score": score,
                "breakdown": score_breakdown,
                "user_id": enriched_data.get("user_id"),
                "src_ip": enriched_data.get("src_ip"),
                "current_country": enriched_data.get("current_country"),
                "is_new_country": enriched_data.get("is_new_country_for_user"),
                "impossible_travel": enriched_data.get("impossible_travel"),
                "is_vpn_or_hosting": enriched_data.get("is_vpn_or_hosting"),
                "is_new_device": enriched_data.get("is_new_device_for_user"),
            },
        )
        db.add(action_log)
        db.commit()
        
        self.logger.info(
            f"Executed decision for alert {alert.id}",
            extra={
                "alert_id": alert.id,
                "case_id": case.id if case else None,
                "playbook": "impossible_travel",
                "action_type": decision["action"],
                "score": score,
                "severity": decision["severity"],
            },
        )
        
        # Return execution summary
        return {
            "alert_id": alert.id,
            "case_id": case.id if case else None,
            "score": score,
            "severity": decision["severity"],
            "action": decision["action"],
            "breakdown": score_breakdown,
        }

