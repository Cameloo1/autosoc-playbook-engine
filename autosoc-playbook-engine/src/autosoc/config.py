"""
Centralized configuration module for the AutoSOC Playbook Engine.

This module provides a strongly-typed Settings class using Pydantic BaseSettings,
with sensible defaults for local development and support for environment variable
overrides. All configuration paths and settings are defined here.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

try:
    from pydantic_settings import BaseSettings
except ImportError:
    # Fallback for pydantic v1
    from pydantic import BaseSettings


class Settings(BaseSettings):
    """
    Application configuration settings.

    All fields can be overridden via environment variables. Defaults are
    optimized for local development and will work out of the box.
    """

    # Environment configuration
    ENV: Literal["dev", "test", "prod"] = "dev"
    """Runtime environment indicator (dev/test/prod)."""

    # Database configuration
    DATABASE_URL: str = "sqlite:///./autosoc.db"
    """SQLAlchemy database connection URL. Defaults to SQLite file in project root."""
    
    def get_database_path(self) -> Path:
        """
        Get the absolute path to the database file.
        
        Resolves the database path relative to the project root, ensuring
        it works regardless of the current working directory.
        """
        # Get the project root (parent of src/autosoc/)
        # This file is in src/autosoc/, so go up two levels
        config_file = Path(__file__).resolve()
        project_root = config_file.parent.parent.parent
        db_path = project_root / "autosoc.db"
        return db_path
    
    def get_database_url(self) -> str:
        """
        Get the database URL with absolute path.
        
        Returns an absolute path URL to ensure the database is found
        regardless of the current working directory.
        """
        db_path = self.get_database_path()
        # SQLite URLs need forward slashes even on Windows
        db_path_str = str(db_path).replace("\\", "/")
        return f"sqlite:///{db_path_str}"

    # Demo data paths
    ALERTS_FOLDER: Path = Path("./examples/alerts")
    """Base folder where demo alert JSON files are stored."""

    # Mock Threat Intel resource paths
    KNOWN_BAD_DOMAINS_FILE: Path = Path("./examples/ti/known_bad_domains.json")
    """Path to JSON file containing known malicious domain indicators."""

    KNOWN_BAD_IPS_FILE: Path = Path("./examples/ti/known_bad_ips.json")
    """Path to JSON file containing known malicious IP addresses."""

    VPN_ASNS_FILE: Path = Path("./examples/ti/vpn_asns.json")
    """Path to JSON file containing ASN numbers associated with VPN providers."""

    HOSTING_ASNS_FILE: Path = Path("./examples/ti/hosting_asns.json")
    """Path to JSON file containing ASN numbers associated with hosting providers."""

    DOMAIN_AGE_FILE: Path = Path("./examples/ti/domain_age_map.json")
    """Path to JSON file containing domain age mappings for enrichment."""

    # Email security and DNS enrichment paths
    DNS_RECORDS_FILE: Path = Path("./examples/ti/dns_records.json")
    """Path to JSON file containing DNS record data for domains."""

    WHOIS_DATA_FILE: Path = Path("./examples/ti/whois_data.json")
    """Path to JSON file containing WHOIS data for domains."""

    DOMAINTOOLS_DATA_FILE: Path = Path("./examples/ti/domaintools_data.json")
    """Path to JSON file containing DomainTools-like risk profile data for domains."""

    # DomainTools API configuration (for future real integration)
    DOMAINTOOLS_API_KEY: str = ""
    """DomainTools API key for future integration (currently unused)."""

    DOMAINTOOLS_API_USERNAME: str = ""
    """DomainTools API username for future integration (currently unused)."""

    # Logging configuration
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    """Logging level for the application."""

    STRUCTURED_LOGGING: bool = True
    """Whether to use structured (JSON) logging format."""

    # FastAPI application configuration
    APP_NAME: str = "AutoSOC Playbook Engine"
    """Application name displayed in API documentation and headers."""

    API_V1_PREFIX: str = "/api"
    """URL prefix for v1 API endpoints."""

    class Config:
        """Pydantic configuration for environment variable loading."""

        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    """
    Get the cached global Settings instance.

    This function returns a singleton Settings object that is cached per process.
    The first call will load settings from environment variables and .env file,
    and subsequent calls will return the same instance.

    Returns:
        Settings: The global configuration object.
    """
    return Settings()

