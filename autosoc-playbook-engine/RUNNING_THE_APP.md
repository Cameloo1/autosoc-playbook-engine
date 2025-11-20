# Complete Guide: Running AutoSOC Playbook Engine

This guide provides step-by-step instructions to run the AutoSOC Playbook Engine application.

## Prerequisites

- **Python 3.10 or higher** (Python 3.11+ recommended)
- **pip** (Python package manager)
- **Git** (to clone the repository, if needed)

## Method 1: Local Installation (Recommended)

### Step 1: Navigate to Project Directory

```bash
cd autosoc-playbook-engine
```

### Step 2: Install Dependencies

The project uses `pyproject.toml` for dependency management. Install the package in editable mode:

```bash
pip install -e .
```

**Alternative**: If you prefer to install dependencies directly:

```bash
pip install fastapi uvicorn[standard] sqlalchemy pydantic jinja2 python-multipart typer httpx loguru
```

**Expected Output**: You should see all dependencies being installed successfully.

### Step 3: Initialize the Database

Create the SQLite database and all necessary tables:

```bash
python -m autosoc.cli init-db
```

**Expected Output**:
```
Database initialized successfully.
```

**What this does**:
- Creates `autosoc.db` SQLite database file in the project root
- Creates tables: `alerts`, `cases`, `action_logs`, `analyst_notes`

### Step 4: Ingest Demo Alerts

Load sample alert JSON files into the database:

```bash
python -m autosoc.cli ingest-demo-alerts
```

**Expected Output**:
```
Ingesting alerts from: examples\alerts
Ingested 2 phishing alerts from examples\alerts\phishing
Ingested 2 impossible_travel alerts from examples\alerts\impossible_travel
Ingested 2 outbound_beacon alerts from examples\alerts\outbound_beacon
Ingested 2 brute_force alerts from examples\alerts\brute_force

Total alerts ingested: 8
```

**What this does**:
- Reads JSON files from `examples/alerts/` subdirectories
- Creates `Alert` records with status `NEW`
- Associates each alert with its type (phishing, impossible_travel, outbound_beacon, brute_force)

### Step 5: Run Playbooks for Pending Alerts

Process all alerts by running their respective playbooks:

```bash
python -m autosoc.cli run-pending-alerts
```

**Optional**: Filter by alert type:

```bash
python -m autosoc.cli run-pending-alerts --alert-type phishing
```

**Expected Output**: You should see logs showing:
- Playbook execution for each alert
- Enrichment steps
- Scoring results
- Decision actions (AUTO_CLOSE, CREATE_CASE, QUARANTINE, etc.)
- Case creation and action logging

**What this does**:
- Finds all alerts with status `NEW`
- Selects appropriate playbook based on `alert_type`
- Runs enrichment, scoring, decision-making, and execution
- Updates alert status to `HANDLED` or `IN_PROGRESS`

### Step 6: Start the Web Server

Launch the FastAPI application:

```bash
python -m uvicorn autosoc.main:app --reload
```

**Note**: On Windows, you may need to use `python -m uvicorn` instead of just `uvicorn` if the command isn't in your PATH.

**Expected Output**:
```
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
INFO:     Started reloader process
INFO:     Started server process
INFO:     Waiting for application startup.
INFO:     Application startup complete.
```

**Note**: The `--reload` flag enables auto-reload during development (server restarts on code changes).

### Step 7: Access the Application

Open your web browser and navigate to:

1. **Main Dashboard**: `http://localhost:8000/dashboard`
   - View alert statistics
   - See recent alerts with scores and severities
   - Navigate to cases

2. **Cases List**: `http://localhost:8000/cases`
   - View all cases created by playbooks
   - Filter by case status
   - Click on cases to view details

3. **Case Detail**: `http://localhost:8000/cases/{id}`
   - Complete case timeline
   - Original alert data
   - Enrichment results
   - Action logs
   - Analyst notes

4. **API Documentation**: `http://localhost:8000/docs`
   - Interactive Swagger UI
   - Test API endpoints
   - View request/response schemas

5. **API Endpoints**:
   - `GET /api/alerts` - List alerts
   - `GET /api/alerts/{id}` - Get alert details
   - `GET /api/cases` - List cases
   - `GET /api/cases/{id}` - Get case details
   - `POST /api/cases/{id}/notes` - Add analyst note
   - `POST /api/cases/{id}/status` - Update case status

### Step 8: Stop the Server

Press `CTRL+C` in the terminal to stop the server.

---

## Method 2: Docker (Containerized)

### Prerequisites

- **Docker** installed and running
- **Docker Compose** (usually included with Docker Desktop)

### Step 1: Build and Start Container

```bash
docker compose up --build
```

**Or run in background**:

```bash
docker compose up --build -d
```

**Expected Output**: Container builds and starts, exposing port 8000.

### Step 2: Initialize Database and Data

Run CLI commands inside the container:

```bash
# Initialize database
docker compose exec autosoc python -m autosoc.cli init-db

# Ingest demo alerts
docker compose exec autosoc python -m autosoc.cli ingest-demo-alerts

# Run playbooks
docker compose exec autosoc python -m autosoc.cli run-pending-alerts
```

### Step 3: Access the Application

The application is available at `http://localhost:8000/` (same URLs as Method 1).

### Step 4: Stop Container

```bash
docker compose down
```

---

## Complete Demo Workflow

Here's the complete sequence to run a full demo:

```bash
# 1. Install dependencies
pip install -e .

# 2. Initialize database
python -m autosoc.cli init-db

# 3. Ingest demo alerts
python -m autosoc.cli ingest-demo-alerts

# 4. Run playbooks
python -m autosoc.cli run-pending-alerts

# 5. Start server (in a separate terminal or background)
python -m uvicorn autosoc.main:app --reload

# 6. Open browser to http://localhost:8000/dashboard
```

---

## Troubleshooting

### Issue: "ModuleNotFoundError: No module named 'autosoc'"

**Solution**: Make sure you've installed the package:
```bash
pip install -e .
```

### Issue: "Database file not found" or "Table doesn't exist"

**Solution**: Initialize the database:
```bash
python -m autosoc.cli init-db
```

### Issue: "No alerts found" or "No pending alerts"

**Solution**: Ingest demo alerts:
```bash
python -m autosoc.cli ingest-demo-alerts
```

### Issue: Port 8000 already in use

**Solution**: Use a different port:
```bash
python -m uvicorn autosoc.main:app --reload --port 8001
```
Then access at `http://localhost:8001`

### Issue: Playbook execution errors

**Solution**: Check the logs for specific errors. Common issues:
- Missing threat intelligence data files (check `examples/ti/` directory)
- Database constraint violations (may require code fixes)
- Missing enrichment utilities

### Issue: Docker container won't start

**Solution**: 
- Check Docker is running: `docker ps`
- Check for port conflicts: `netstat -an | grep 8000`
- View container logs: `docker compose logs autosoc`

---

## Verifying Everything Works

### Check 1: Database Created

```bash
ls -la autosoc.db
```

Should show the SQLite database file.

### Check 2: Alerts Ingested

```bash
python -c "from autosoc.db import SessionLocal; from autosoc.models import Alert; db = SessionLocal(); print(f'Alerts: {db.query(Alert).count()}'); db.close()"
```

Should show the number of alerts (8 if you ingested all demo alerts).

### Check 3: Server Running

Visit `http://localhost:8000/docs` - you should see the Swagger UI.

### Check 4: Dashboard Accessible

Visit `http://localhost:8000/dashboard` - you should see the SOC dashboard.

---

## Next Steps

After successfully running the app:

1. **Explore the Dashboard**: Navigate through alerts and cases
2. **Review Cases**: Click on cases to see timelines and action logs
3. **Add Notes**: Use the case detail page to add analyst notes
4. **Check API**: Use `/docs` to test API endpoints
5. **Read Documentation**: 
   - [Architecture](docs/architecture.md)
   - [Playbooks](docs/playbooks.md)
   - [Vendor Mapping](docs/vendor_mapping.md)

---

## Additional CLI Commands

### Reset Demo Environment

```bash
python -m autosoc.cli reset-demo
```

This will:
- Drop and recreate all database tables
- Ingest demo alerts again
- (Does not run playbooks automatically)

### View Help

```bash
python -m autosoc.cli --help
```

---

## Development Tips

1. **Auto-reload**: The `--reload` flag in uvicorn automatically restarts the server when you change code
2. **Database Location**: The SQLite database (`autosoc.db`) is in the project root
3. **Logs**: Check terminal output for structured JSON logs
4. **API Testing**: Use the Swagger UI at `/docs` to test endpoints interactively

---

## Support

If you encounter issues:

1. Check the logs in the terminal
2. Verify all prerequisites are installed
3. Ensure the database is initialized
4. Review the [Architecture documentation](docs/architecture.md) for system details

