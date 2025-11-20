"""
Centralized logging configuration for the autosoc-playbook-engine.

This module provides JSON-like structured logging for both engineering
discipline and incident response (IR) audit use cases. It supports
enrichment fields like alert_id, case_id, playbook, and action_type
to enable case reconstruction and audit trails.
"""

import json
import logging
import sys
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict


class JSONLogFormatter(logging.Formatter):
    """
    Custom formatter that produces JSON-structured log records.
    
    Includes standard fields (timestamp, level, logger, message) and
    optional enrichment fields (alert_id, case_id, playbook, action_type)
    when provided via the 'extra' parameter in logging calls.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        """
        Format a log record as a JSON string.
        
        Args:
            record: The log record to format
            
        Returns:
            A JSON string representation of the log record
        """
        # Build base log record with required fields
        log_record: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        
        # Add enrichment fields if present (only non-None values)
        enrichment_fields = {
            "alert_id": getattr(record, "alert_id", None),
            "case_id": getattr(record, "case_id", None),
            "playbook": getattr(record, "playbook", None),
            "action_type": getattr(record, "action_type", None),
        }
        
        for key, value in enrichment_fields.items():
            if value is not None:
                log_record[key] = value
        
        return json.dumps(log_record, ensure_ascii=False)


def _configure_root_logger() -> None:
    """
    Configure the root logger with a JSON formatter and StreamHandler.
    
    This function is idempotent - it will not add duplicate handlers
    if called multiple times. The handler writes to stderr by default.
    """
    root_logger = logging.getLogger()
    
    # Check if handlers are already configured
    if root_logger.handlers:
        return
    
    # Set default log level
    root_logger.setLevel(logging.INFO)
    
    # Create StreamHandler that writes to stderr
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JSONLogFormatter())
    
    # Attach handler to root logger
    root_logger.addHandler(handler)


@lru_cache()
def get_logger(name: str) -> logging.Logger:
    """
    Get a configured logger for the given module/name.
    
    This is the single entry point for obtaining loggers throughout
    the project. On first call, it ensures the root logger is configured
    with JSON formatting. Subsequent calls return cached loggers.
    
    Usage example:
        from autosoc.logging_config import get_logger
        
        logger = get_logger(__name__)
        
        logger.info(
            "Processed alert successfully",
            extra={
                "alert_id": alert.id,
                "case_id": case.id,
                "playbook": "phishing",
                "action_type": "AUTO_CLOSE",
            },
        )
    
    Notes:
        - If a particular context (like case_id) is not available,
          the caller can omit it from the 'extra' dict.
        - The logger is safe to use in:
          * Playbooks (e.g., playbooks/phishing_email.py)
          * Services (e.g., services/action_service.py, services/playbook_runner.py)
          * CLI commands (cli.py)
        - All logs are emitted to stderr in JSON format.
        - Enrichment fields (alert_id, case_id, playbook, action_type)
          are optional and will only appear in logs if provided.
    
    Args:
        name: The logger name, typically __name__ of the calling module
        
    Returns:
        A configured Logger instance that supports structured logging
    """
    # Ensure root logger is configured on first call
    _configure_root_logger()
    
    return logging.getLogger(name)

