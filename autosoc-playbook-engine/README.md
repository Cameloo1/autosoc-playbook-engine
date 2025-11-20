# AutoSOC Playbook Engine

AutoSOC Playbook Engine is a mini-SOAR (Security Orchestration, Automation, and Response) and mini-SOC (Security Operations Center) platform implemented in Python and FastAPI. The system demonstrates automated security incident response by ingesting SIEM-style alerts, enriching them with threat intelligence and contextual data, scoring them for risk, and executing automated response actions through a playbook-driven architecture.

This project showcases the design and implementation of SOC automation concepts including playbook orchestration, enrichment pipelines, risk-based scoring algorithms, and case management workflows. It demonstrates understanding of how security operations centers process alerts, make triage decisions, and execute response actions—concepts that translate directly to enterprise SOAR platforms like Splunk SOAR (Phantom) and Cortex XSOAR.

The platform includes a simple web dashboard for analysts to review cases, view audit timelines, and manage incident lifecycles. All playbooks follow a consistent pattern of enrichment, scoring, decision-making, and execution, with clear thresholds and severity mappings that align with MITRE ATT&CK techniques and CIS Controls.

## Features

### Playbooks

The platform includes four automated playbooks:

- **Phishing**: Detects suspicious emails through domain reputation, brand impersonation, URL analysis, and dangerous attachment detection. Scores alerts and automatically quarantines high-risk emails.
- **Impossible Travel**: Identifies account compromise by detecting logins from geographically impossible locations, new countries, VPN/hosting ASNs, and unknown devices. Recommends account lock/reset for high-risk detections.
- **Outbound Beaconing**: Detects potential C2 (command-and-control) communication through connection frequency analysis, destination reputation checks, host criticality assessment, and suspicious process detection. Automatically isolates hosts for critical threats.
- **Brute-Force / Password Spray**: Identifies authentication attacks by aggregating login failures, detecting password spray patterns (multiple accounts targeted), and checking source IP reputation. Automatically blocks IPs and notifies security for high-risk attacks.

### Enrichment & Scoring

- **Threat Intelligence**: Mock threat intel lookups for domain/IP reputation, domain age, ASN classification (VPN/hosting), and known C2 indicators. All data is deterministic and loaded from local JSON files for demo purposes.
- **Baselines**: User behavior baselines (known countries, devices, last login) and host profiles (criticality, type) for anomaly detection.
- **GeoIP**: IP geolocation lookups (country, city, coordinates) for travel analysis and geographic context.
- **Risk Scoring**: Point-based scoring system with transparent breakdowns. Each playbook uses tiered thresholds (low/medium/high) to determine automated actions.

### Case Management

- **Case Lifecycle**: Cases are created from high-risk alerts with statuses: `NEW`, `IN_PROGRESS`, `ESCALATED`, `CONTAINED`, `CLOSED`.
- **Case Ownership**: Assignable case owners for analyst workload management.
- **Analyst Notes**: Human-readable notes attached to cases for collaboration and investigation documentation.
- **Audit Timeline**: Chronological timeline combining alert creation, playbook decisions, automated actions (quarantine, isolate, block IP), and analyst notes.

### Dashboard & API

- **Web Dashboard**: FastAPI + Jinja2 templates providing:
  - `/dashboard` – High-level SOC view with alert statistics and recent alerts
  - `/cases` – Case listing with status filters
  - `/cases/{id}` – Full case detail page with complete timeline view
- **REST API**: JSON API endpoints for programmatic access (`/api/alerts`, `/api/cases`, etc.)
- **Interactive API Docs**: Swagger UI at `/docs` for testing endpoints

## Tech Stack

- **Language**: Python 3.10+
- **Web Framework**: FastAPI
- **Database**: SQLite with SQLAlchemy ORM
- **Templates**: Jinja2
- **CLI**: Typer
- **Logging**: Loguru (structured logging)
- **Testing**: pytest
- **Containerization**: Docker, Docker Compose

## Quick Start

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)

### Installation

1. **Clone the repository**:

```bash
git clone <REPO_URL>
cd autosoc-playbook-engine
```

2. **Install dependencies**:

The project uses `pyproject.toml` for dependency management. Install with pip:

```bash
pip install -e .
```

Or install dependencies directly:

```bash
pip install fastapi uvicorn[standard] sqlalchemy pydantic jinja2 python-multipart typer httpx loguru
```

### Demo Flow

Run the complete end-to-end demo:

1. **Initialize the database**:

```bash
python -m autosoc.cli init-db
```

This creates the SQLite database (`autosoc.db`) and all necessary tables (alerts, cases, action_logs, analyst_notes).

2. **Ingest demo alerts**:

```bash
python -m autosoc.cli ingest-demo-alerts
```

This reads JSON alert files from `examples/alerts/` and creates `Alert` records with status `NEW`. Demo alerts include:
- Malicious and benign phishing examples
- True positive and false positive impossible travel alerts
- C2 beaconing and benign network traffic
- Password spray attacks and login noise

3. **Run playbooks for pending alerts**:

```bash
python -m autosoc.cli run-pending-alerts
```

This processes all alerts with status `NEW`, runs the appropriate playbook (based on `alert_type`), and executes automated decisions. You can filter by alert type:

```bash
python -m autosoc.cli run-pending-alerts --alert-type phishing
```

4. **Start the web dashboard**:

```bash
python -m uvicorn autosoc.main:app --reload
```

**Note**: On Windows, use `python -m uvicorn` instead of just `uvicorn` if the command isn't in your PATH.

The application will be available at:
- **Dashboard**: `http://localhost:8000/dashboard`
- **Cases List**: `http://localhost:8000/cases`
- **API Documentation**: `http://localhost:8000/docs`

## Run with Docker

The easiest way to run AutoSOC without installing Python dependencies locally is using Docker.

### Quick Start

Build and start the container:

```bash
docker compose up --build
```

Or run in the background:

```bash
docker compose up --build -d
```

The application will be available at `http://localhost:8000/` with the dashboard at `/dashboard`.

### Initialize Demo Data

To set up the database and ingest demo alerts, run CLI commands inside the container:

```bash
# Initialize the database
docker compose exec autosoc python -m autosoc.cli init-db

# Ingest demo alerts
docker compose exec autosoc python -m autosoc.cli ingest-demo-alerts

# Run playbooks for pending alerts
docker compose exec autosoc python -m autosoc.cli run-pending-alerts
```

The Docker setup includes volume mounts for:
- `./autosoc.db` – SQLite database (persists between container restarts)
- `./examples` – Demo alert files (accessible from inside the container)

## Screenshots

### Dashboard

![Dashboard view](docs/img/dashboard.png)

The main SOC dashboard shows alert statistics, recent alerts with scores and severities, and quick navigation to cases.

### Case Detail

![Case detail view](docs/img/case-detail.png)

The case detail page displays the complete investigation timeline, including alert data, enrichment results, playbook decisions, automated actions, and analyst notes.

### Timeline

![Case timeline](docs/img/case-timeline.png)

The chronological timeline view shows all events in a case: alert creation, playbook execution, response actions, and analyst interventions.

*Note: Screenshots are placeholders. Actual dashboard screenshots will be added to `docs/img/`.*

## Security & Frameworks

### MITRE ATT&CK Mapping

The playbooks align with MITRE ATT&CK techniques:

- **Phishing** → `T1566` (Phishing: Initial Access), `T1204` (User Execution)
- **Impossible Travel** → `T1078` (Valid Accounts), `T1110` (Brute Force) support
- **Outbound Beaconing** → `TA0011` (Command and Control), `T1071` (Application Layer Protocol)
- **Brute-Force** → `T1110` (Brute Force)

Each playbook implements detection and response logic that addresses these attack techniques through enrichment, scoring, and automated containment actions.

### CIS Controls

The project supports elements of CIS Critical Security Controls:

- **Control 8** (Audit Log Management): All playbook actions are logged in `ActionLog` for complete audit trails
- **Control 9** (Email and Web Browser Protections): Phishing playbook identifies and contains malicious emails
- **Control 16** (Incident Response Management): Case management system tracks incidents from detection through resolution
- **Control 6** (Access Control Management): Impossible travel and brute-force playbooks detect and respond to account compromise

### Vendor SOAR Mapping

For detailed mappings showing how the AutoSOC playbooks translate to enterprise SOAR platforms, see:

- **[Vendor Mapping](docs/vendor_mapping.md)** – Comprehensive guide mapping each playbook to Splunk SOAR (Phantom) and Cortex XSOAR implementations, including container/incident structures, app/integration actions, and playbook workflows.

## Project Structure

```
autosoc-playbook-engine/
├── src/autosoc/          # Source code
│   ├── playbooks/        # Playbook implementations
│   │   ├── base.py       # Base playbook class
│   │   ├── phishing_email.py
│   │   ├── impossible_travel.py
│   │   ├── outbound_beacon.py
│   │   └── brute_force.py
│   ├── services/         # Business logic services
│   │   ├── playbook_runner.py
│   │   ├── alert_service.py
│   │   ├── case_service.py
│   │   └── action_service.py
│   ├── utils/            # Enrichment utilities
│   │   ├── threat_intel_client.py
│   │   ├── geoip_client.py
│   │   ├── user_baseline.py
│   │   └── asset_baseline.py
│   ├── models.py         # SQLAlchemy ORM models
│   ├── schemas.py        # Pydantic schemas
│   ├── main.py           # FastAPI application
│   └── cli.py            # CLI commands
├── examples/
│   └── alerts/           # Demo alert JSON files
│       ├── phishing/
│       ├── impossible_travel/
│       ├── outbound_beacon/
│       └── brute_force/
├── docs/                 # Documentation
│   ├── architecture.md   # System architecture overview
│   ├── playbooks.md      # Detailed playbook documentation
│   ├── vendor_mapping.md # SOAR platform mappings
│   └── demo_scenarios.md # Scenario walkthroughs
└── README.md            # This file
```

## Further Reading

- **[Architecture Overview](docs/architecture.md)** – Detailed system architecture, component breakdown, data flow, and extensibility guide
- **[Playbooks Documentation](docs/playbooks.md)** – Complete playbook documentation with scoring rules, enrichment steps, and action thresholds
- **[Vendor Mapping](docs/vendor_mapping.md)** – How AutoSOC playbooks map to Splunk SOAR and Cortex XSOAR
- **[Demo Scenarios](docs/demo_scenarios.md)** – Guided walkthrough of specific alert scenarios and expected outcomes

## Status

This project is a demonstration/portfolio piece showcasing SOC automation and SOAR concepts. Current implementation includes:

- ✅ Four fully functional playbooks with enrichment, scoring, and automated actions
- ✅ Case management system with status lifecycle and analyst notes
- ✅ Web dashboard with timeline views
- ✅ CLI for database management and alert processing
- ✅ Docker support for easy deployment
- ✅ Comprehensive documentation

Potential future enhancements could include:
- Additional playbooks (malware, data exfiltration, etc.)
- Real threat intelligence API integrations
- Authentication and authorization for the dashboard
- Multi-tenant support
- Advanced analytics and reporting
