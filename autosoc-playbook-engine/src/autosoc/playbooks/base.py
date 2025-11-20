from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any, Dict, Tuple, TypedDict, Literal, Optional

from sqlalchemy.orm import Session

"""
This module defines the abstract base class for all playbooks in the AutoSOC engine.

A playbook's responsibility is to:
1. Enrich the alert (add context, TI, baselines).
2. Score the risk (calculate a numeric score + breakdown).
3. Decide on an action (severity, auto-close, escalate, etc.).
4. Execute the decision (update DB, logs, etc.).

Concrete playbooks (e.g. Phishing, Impossible Travel) must subclass BasePlaybook.
"""

# 1. Type definitions
JSONDict = Dict[str, Any]
ScoreBreakdown = Dict[str, int]

class PlaybookDecision(TypedDict, total=False):
    """
    Captures the output of the 'decide' phase.
    """
    action: str           # e.g. "AUTO_CLOSE", "CREATE_CASE", "CONTAIN_HOST"
    severity: Literal["low", "medium", "high", "critical"]
    needs_case: bool
    auto_quarantine: bool
    auto_isolate_host: bool
    auto_block_ip: bool
    metadata: JSONDict    # arbitrary extra decision details

class PlaybookResult(TypedDict, total=False):
    """
    Describes the final output of 'run_playbook'.
    """
    alert_id: int
    case_id: Optional[int]
    score: Optional[int]
    decision: PlaybookDecision
    enriched_data: JSONDict

class BasePlaybook(ABC):
    """
    Abstract base class for all playbooks in the AutoSOC engine.

    Concrete playbooks (e.g. phishing, impossible travel, outbound beaconing, brute force)
    must implement the core steps:
    - enrich: add contextual information to the raw alert
    - score: calculate a numeric risk score and a transparent breakdown
    - decide: translate score + enrichment into a decision (action, severity, etc.)
    - execute: perform the decision (update alert/case records, add action logs, etc.)
    """

    # class attribute: the alert_type this playbook handles, e.g. "phishing"
    alert_type: str

    def __init__(self, logger: Any = None) -> None:
        """
        Initialize the playbook, optionally with a logger.
        """
        self.logger = logger

    @abstractmethod
    def enrich(self, alert: Any, db: Session) -> JSONDict:
        """
        Enrich the raw alert data with extra context (TI, baselines, etc.).

        Args:
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.

        Returns:
            A dictionary of enriched data to be persisted.
        """
        raise NotImplementedError

    @abstractmethod
    def score(self, enriched_data: JSONDict) -> Tuple[int, ScoreBreakdown]:
        """
        Calculate a risk score based on enriched data.

        Args:
            enriched_data: The dictionary returned by enrich().

        Returns:
            A tuple (score, breakdown), where:
            - score is an integer (higher = riskier).
            - breakdown maps condition descriptions to points.
        """
        raise NotImplementedError

    @abstractmethod
    def decide(self, score: int, enriched_data: JSONDict) -> PlaybookDecision:
        """
        Determine the action and severity based on score and context.

        Args:
            score: The numeric risk score.
            enriched_data: The enriched data dictionary.

        Returns:
            A PlaybookDecision TypedDict indicating action, severity, etc.
        """
        raise NotImplementedError

    @abstractmethod
    def execute(self, decision: PlaybookDecision, alert: Any, db: Session) -> JSONDict:
        """
        Execute the chosen decision (e.g. create case, log action).

        Args:
            decision: The decision dictionary from decide().
            alert: The ORM Alert instance.
            db: The SQLAlchemy session.

        Returns:
            A dictionary with execution details (e.g. {"case_id": 123}).
        """
        raise NotImplementedError

    def run_playbook(self, alert: Any, db: Session) -> PlaybookResult:
        """
        Orchestrate the full playbook execution for a single alert:

        1. Enrich the raw alert data.
        2. Score the enriched data.
        3. Decide what to do based on score + enrichment.
        4. Execute the decision (update DB, create case, log actions).

        Returns a PlaybookResult dict capturing the key outputs.
        """
        # 1. Enrich
        enriched_data = self.enrich(alert, db)

        # 2. Score
        score, breakdown = self.score(enriched_data)

        # 3. Decide
        decision = self.decide(score, enriched_data)
        
        # Embed score breakdown if not present
        if "metadata" not in decision:
            decision["metadata"] = {}
        decision["metadata"]["score_breakdown"] = breakdown

        # 4. Execute
        execution_result = self.execute(decision, alert, db)

        # 5. Construct Result
        result: PlaybookResult = {
            "alert_id": getattr(alert, "id", None),
            "case_id": execution_result.get("case_id"),
            "score": score,
            "decision": decision,
            "enriched_data": enriched_data,
        }

        return result

