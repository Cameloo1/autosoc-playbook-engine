# Architecture Overview

AutoSOC Playbook Engine is a mini-SOAR (Security Orchestration, Automation, and Response) and mini-SOC (Security Operations Center) platform designed to demonstrate automated security incident response workflows. The system ingests security alerts, enriches them with threat intelligence and contextual data, scores them for risk, and executes automated response actions through a playbook-driven architecture.

## High-Level Architecture

The platform follows a modular architecture with clear separation of concerns:

```
Ingestion → Alert Storage (DB) → Playbook Engine → Cases & Action Logs → Dashboard & API
```

### Data Flow

1. **Ingestion**: JSON alert files from `examples/alerts/` are read by `autosoc.ingestors.file_ingestor` and persisted as `Alert` records in SQLite with status `NEW`.

2. **Alert Storage**: All alerts are stored in the database (`autosoc.db`) with raw JSON data in `Alert.raw_data` and optional enrichment in `Alert.enriched_data`.

3. **Playbook Engine**: The `autosoc.services.playbook_runner` selects the appropriate playbook based on `Alert.alert_type`, executes enrichment, scoring, decision-making, and action execution. For phishing alerts, the engine routes the sender domain and related metadata through a dedicated **Email Security & DNS Enrichment** component that orchestrates calls to `email_security_client`, `whois_client`, `domaintools_client`, and `threat_intel_client` to build a rich, consolidated picture of the sender's infrastructure and reputation before scoring.

4. **Cases & Action Logs**: High-risk alerts trigger case creation (`Case` records) and response actions are logged in `ActionLog` for audit trails.

5. **Dashboard & API**: FastAPI serves HTML dashboards and REST API endpoints at `/dashboard`, `/cases`, `/api/alerts`, etc., allowing analysts to review and manage incidents.

## Component Breakdown

### Ingestion

Ingestion is primarily handled by `autosoc.ingestors.file_ingestor` and `autosoc.cli` commands.

**Module**: `src/autosoc/ingestors/file_ingestor.py`

- `create_alerts_from_files()`: Reads JSON files from a folder, creates `Alert` ORM objects, and persists them with `status="NEW"`.
- `load_alerts_from_folder()`: Parses JSON alert files and attaches metadata.

**CLI Integration**: The `ingest-demo-alerts` command (`autosoc.cli`) processes alert type subfolders (`phishing/`, `impossible_travel/`, `outbound_beacon/`, `brute_force/`) and creates database records.

**Responsibilities**:
- Convert JSON alert files into `Alert` database rows.
- Set initial status to `NEW`.
- Associate alerts with their alert type (phishing, impossible_travel, etc.).

### Data Model

The data model is defined in `src/autosoc/models.py` using SQLAlchemy ORM with SQLite as the backend.

**Core Entities**:

1. **Alert** (`alerts` table):
   - `id`, `alert_type`, `raw_data` (JSON), `enriched_data` (JSON), `score`, `severity`, `status`, `created_at`, `updated_at`
   - One-to-one relationship with `Case`.
   - One-to-many relationship with `ActionLog`.

2. **Case** (`cases` table):
   - `id`, `alert_id` (FK), `case_status`, `severity`, `owner`, `created_at`, `closed_at`
   - One-to-one relationship with `Alert`.
   - One-to-many relationships with `ActionLog` and `AnalystNote`.

3. **ActionLog** (`action_logs` table):
   - `id`, `alert_id` (FK), `case_id` (FK, nullable), `playbook`, `action_type`, `details` (JSON), `timestamp`
   - Many-to-one relationships with `Alert` and `Case`.

4. **AnalystNote** (`analyst_notes` table):
   - `id`, `case_id` (FK), `author`, `note`, `created_at`
   - Many-to-one relationship with `Case`.

**Key Relationships**:
- `Alert` ↔ `Case`: One-to-one (a case is created from one alert).
- `Alert` ↔ `ActionLog`: One-to-many (an alert can have multiple actions).
- `Case` ↔ `ActionLog`: One-to-many (a case tracks multiple actions).
- `Case` ↔ `AnalystNote`: One-to-many (analysts add notes to cases).

**Database Configuration**: Defined in `autosoc.db` with SQLAlchemy engine and session management. The `get_db()` function provides FastAPI dependency injection for database sessions.

### Playbook Engine

The playbook engine is the core automation layer, implemented in `autosoc.services.playbook_runner` and `autosoc.playbooks.base`.

**Module**: `src/autosoc/services/playbook_runner.py`

- `PLAYBOOK_REGISTRY`: Dictionary mapping alert types to playbook classes.
- `get_playbook_for_alert_type()`: Retrieves the appropriate playbook class for an alert type.
- `run_playbook_for_alert()`: Loads an alert, instantiates the playbook, and executes it.
- `run_all_pending_playbooks()`: Processes all alerts with status `NEW`, optionally filtered by alert type.

**Base Playbook Class**: `src/autosoc/playbooks/base.py`

All playbooks inherit from `BasePlaybook` and implement four abstract methods:

1. **`enrich()`**: Adds contextual data (threat intelligence, baselines, GeoIP) to `Alert.raw_data` and stores it in `Alert.enriched_data`.
2. **`score()`**: Calculates a numeric risk score (0-100+) and returns a breakdown dictionary mapping conditions to point contributions.
3. **`decide()`**: Translates score and enriched data into a `PlaybookDecision` (action, severity, needs_case, auto_quarantine, etc.).
4. **`execute()`**: Performs the decision by updating alerts, creating cases, logging actions, and executing response actions (quarantine, isolate, block IP).

**Orchestration**: `BasePlaybook.run_playbook()` calls enrich → score → decide → execute in sequence and returns a `PlaybookResult`.

**Registered Playbooks**:
- `phishing` → `PhishingPlaybook` (uses Email Security & DNS Enrichment: SPF/DKIM/DMARC, DNS, reverse DNS, WHOIS, DomainTools-style risk profiling, and traditional threat intel)
- `impossible_travel` → `ImpossibleTravelPlaybook`
- `outbound_beacon` → `OutboundBeaconPlaybook`
- `brute_force` → `BruteForcePlaybook`

**Email Security & DNS Enrichment Component**:

The phishing playbook leverages a dedicated enrichment layer that combines multiple data sources to evaluate email authenticity and domain infrastructure:

- **Email Authentication**: SPF, DKIM, and DMARC validation via `email_security_client.get_email_auth_results()` to verify sender legitimacy.
- **DNS Analysis**: MX record lookup, SPF/DMARC record presence checks, and DKIM selector discovery via `email_security_client.get_dns_records()`.
- **Reverse DNS**: PTR record lookup and sender domain consistency validation via `email_security_client.get_reverse_dns()`.
- **WHOIS Enrichment**: Domain registration metadata (registrar, creation dates, country, organization, privacy protection) via `whois_client.get_whois()`.
- **Domain Risk Profiling**: DomainTools-style risk scores, proximity indicators, and threat flags (phishing/malware hosting, parking) via `domaintools_client.get_domaintools_profile()`.
- **Traditional Threat Intel**: Known-bad domain lists and domain age analysis via `threat_intel_client.check_domain()` and `threat_intel_client.get_domain_age_days()`.

This multi-layered enrichment approach provides the phishing playbook with infrastructure-aware detection capabilities, enabling it to differentiate between legitimate marketing emails and sophisticated phishing campaigns by evaluating sender authentication, DNS hygiene, domain reputation, and registration patterns.

### Services

Service modules encapsulate database operations and business logic:

1. **Alert Service** (`autosoc.services.alert_service`):
   - `get_pending_alerts()`: Queries alerts with status `NEW`.
   - `update_alert_status()`: Updates alert status, score, and severity.

2. **Case Service** (`autosoc.services.case_service`):
   - `create_case_for_alert()`: Creates a new case for an alert.
   - `get_or_create_case_for_alert()`: Retrieves existing case or creates one.
   - `update_case_status()`: Updates case status (NEW, IN_PROGRESS, ESCALATED, CONTAINED, CLOSED).
   - `add_note()`: Adds analyst notes to cases.

3. **Action Service** (`autosoc.services.action_service`):
   - `log_action()`: Creates `ActionLog` entries for audit trails.
   - `simulate_quarantine_email()`: Logs email quarantine actions.
   - `simulate_isolate_host()`: Logs host isolation actions.
   - `simulate_block_ip()`: Logs IP blocking actions.
   - `simulate_create_ticket()`: Logs ticket creation in external systems.

4. **Enrichment Utilities** (`autosoc.utils/`):
   - `threat_intel_client`: Domain/IP reputation checks, domain age lookups, ASN classification (mock data from JSON files).
   - `geoip_client`: IP geolocation (country, city, coordinates) from static mapping.
   - `user_baseline`: User behavior baselines (known countries, devices, last login) from JSON files.
   - `asset_baseline`: Host criticality and profile data for beaconing playbook.
   - `email_security_client`: Email authentication (SPF/DKIM/DMARC) evaluation, DNS record lookups, and reverse DNS (PTR) queries for phishing playbook.
   - `whois_client`: Domain registration information (registrar, creation dates, country, organization, privacy protection status).
   - `domaintools_client`: DomainTools-style risk profiling (risk scores, proximity scores, phishing/malware hosting flags, parking detection).

### Web API & Dashboard

The FastAPI application (`autosoc.main`) provides both JSON REST API and HTML dashboard views.

**Module**: `src/autosoc/main.py`

**JSON API Endpoints** (`/api/*`):
- `GET /api/alerts`: List alerts with optional status/type filtering.
- `GET /api/alerts/{id}`: Get alert details.
- `POST /api/alerts/{id}/run-playbook`: Manually trigger playbook execution.
- `GET /api/cases`: List cases with optional status filtering.
- `GET /api/cases/{id}`: Get case details with related alert, actions, and notes.
- `POST /api/cases/{id}/notes`: Add analyst note to a case.
- `POST /api/cases/{id}/status`: Update case status.

**HTML Dashboard Routes**:
- `GET /`: Redirects to `/dashboard`.
- `GET /dashboard`: Main SOC dashboard with statistics (total alerts, open cases) and recent alerts list.
- `GET /cases`: Cases listing page with status filters.
- `GET /cases/{id}`: Case detail page with timeline view (alert creation, actions, notes in chronological order).
- `POST /cases/{id}/notes`: Form submission for adding notes.
- `POST /cases/{id}/status`: Form submission for updating case status.

**Templates**: Jinja2 templates in `src/autosoc/templates/` (base.html, dashboard.html, cases.html, case_detail.html).

**Static Files**: CSS/JS served from `src/autosoc/static/` via FastAPI static file mounting.

### CLI Workflow

The CLI (`autosoc.cli`) provides administrative commands for database setup and alert processing.

**Module**: `src/autosoc/cli.py` (Typer-based)

**Commands**:
- `init-db`: Creates database schema (all tables) using SQLAlchemy `Base.metadata.create_all()`.
- `ingest-demo-alerts`: Reads JSON files from `examples/alerts/` subfolders, creates `Alert` records with status `NEW`.
- `run-pending-alerts [--alert-type TYPE]`: Runs playbooks for all alerts with status `NEW`, optionally filtered by alert type.
- `reset-demo`: Drops and recreates database schema, then ingests demo alerts.

**Usage**: `python -m autosoc.cli <command>`

## Configuration

Configuration is centralized in `autosoc.config` using Pydantic Settings.

**Module**: `src/autosoc/config.py`

**Settings** (`Settings` class):
- `DATABASE_URL`: SQLite connection string (default: `sqlite:///./autosoc.db`).
- `ALERTS_FOLDER`: Path to demo alerts directory (default: `./examples/alerts`).
- `KNOWN_BAD_DOMAINS_FILE`, `KNOWN_BAD_IPS_FILE`: Threat intelligence JSON file paths.
- `VPN_ASNS_FILE`, `HOSTING_ASNS_FILE`: ASN classification file paths.
- `DOMAIN_AGE_FILE`: Domain age lookup file path.
- `LOG_LEVEL`, `STRUCTURED_LOGGING`: Logging configuration.

**Access**: `get_settings()` returns a cached singleton `Settings` instance.

## Extensibility

### Adding a New Playbook

1. Create a new playbook class in `src/autosoc/playbooks/` inheriting from `BasePlaybook`.
2. Implement `enrich()`, `score()`, `decide()`, and `execute()` methods.
3. Set the class attribute `alert_type` (e.g., `alert_type: str = "malware"`).
4. Register it in `autosoc.services.playbook_runner.PLAYBOOK_REGISTRY`.

**Example**:
```python
# src/autosoc/playbooks/malware.py
class MalwarePlaybook(BasePlaybook):
    alert_type: str = "malware"
    # ... implement methods ...

# src/autosoc/services/playbook_runner.py
PLAYBOOK_REGISTRY = {
    # ... existing ...
    "malware": MalwarePlaybook,
}
```

### Adding a New Alert Type

1. Create demo alert JSON files in `examples/alerts/<alert_type>/`.
2. Add the alert type to `cli.py` in the `alert_type_folders` mapping.
3. Create and register a playbook for the alert type (see above).

### Extending Dashboard Views

1. Add new routes in `main.py` (HTML or API endpoints).
2. Create Jinja2 templates in `src/autosoc/templates/` if needed.
3. Extend `schemas.py` with new Pydantic models for API responses.

### Adding New Enrichment Sources

1. Create a utility module in `src/autosoc/utils/`.
2. Implement functions that return dictionaries compatible with enrichment data.
3. Import and use in playbook `enrich()` methods.

### Adding Response Actions

1. Add new action simulation functions in `autosoc.services.action_service`.
2. Call them from playbook `execute()` methods when appropriate.
3. Actions are logged as `ActionLog` entries with `action_type` field.

## Technology Stack

- **Python 3.10+**: Core language.
- **FastAPI**: Web framework for API and dashboard.
- **SQLAlchemy**: ORM for database operations.
- **SQLite**: Database backend (file-based, suitable for demos).
- **Typer**: CLI framework.
- **Pydantic**: Data validation and settings management.
- **Jinja2**: HTML template rendering.
- **Loguru** (via logging_config): Structured logging.

## Deployment

The project includes Docker support via `Dockerfile` and `docker-compose.yml`:

- Build: `docker compose up --build`
- CLI commands: `docker compose exec autosoc python -m autosoc.cli <command>`
- Web access: `http://localhost:8000/dashboard`

Database and example files are volume-mounted for persistence.

