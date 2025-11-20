# How to Populate Dashboard and Cases

This guide explains how to populate the AutoSOC dashboard and cases list with data.

## Quick Summary

To populate the dashboard and cases, you need to:
1. **Initialize the database** (if not done)
2. **Ingest demo alerts** (loads alert JSON files)
3. **Run playbooks** (processes alerts and creates cases for high-risk alerts)
4. **View in dashboard** (refresh browser to see results)

## Step-by-Step Instructions

### Step 1: Ensure Database is Initialized

```bash
python -m autosoc.cli init-db
```

This creates the SQLite database and all tables.

### Step 2: Ingest Demo Alerts

```bash
python -m autosoc.cli ingest-demo-alerts
```

This loads alert JSON files from `examples/alerts/` into the database. You should see output like:
```
Ingested 2 phishing alerts from examples/alerts/phishing
Ingested 2 impossible_travel alerts from examples/alerts/impossible_travel
Ingested 2 outbound_beacon alerts from examples/alerts/outbound_beacon
Ingested 2 brute_force alerts from examples/alerts/brute_force

Total alerts ingested: 8
```

### Step 3: Run Playbooks to Process Alerts

Playbooks will:
- Enrich alerts with threat intelligence
- Score alerts for risk
- Create cases for medium/high-risk alerts
- Execute automated actions (quarantine, block IP, etc.)

**Option A: Process all alert types at once**
```bash
python -m autosoc.cli run-pending-alerts
```

**Option B: Process by alert type** (recommended if you encounter errors)
```bash
# Process phishing alerts
python -m autosoc.cli run-pending-alerts --alert-type phishing

# Process outbound beacon alerts
python -m autosoc.cli run-pending-alerts --alert-type outbound_beacon

# Process brute-force alerts
python -m autosoc.cli run-pending-alerts --alert-type brute_force
```

**Note**: The `impossible_travel` playbook currently has a bug, so you may want to skip it or process it separately.

### Step 4: Verify Data

Check how many alerts and cases you have:

```bash
python -c "from autosoc.db import SessionLocal; from autosoc.models import Alert, Case; db = SessionLocal(); print(f'Alerts: {db.query(Alert).count()}'); print(f'Cases: {db.query(Case).count()}'); db.close()"
```

### Step 5: View in Dashboard

1. **Start the server** (if not already running):
   ```bash
   python -m uvicorn autosoc.main:app --reload
   ```

2. **Open your browser** to:
   - **Dashboard**: `http://localhost:8000/dashboard`
   - **Cases List**: `http://localhost:8000/cases`

3. **Refresh the page** if you just processed alerts

## Understanding Case Creation

Not all alerts create cases. Cases are only created for alerts that meet certain risk thresholds:

### Phishing Playbook
- **Score < 20**: Auto-closed, no case
- **Score 20-59**: Creates case (medium severity)
- **Score ≥ 60**: Creates case + auto-quarantine (high severity)

### Outbound Beacon Playbook
- **Score < 30**: Monitor only, no case
- **Score 30-69**: Creates case (high severity)
- **Score ≥ 70**: Creates case + host isolation (critical severity)

### Brute-Force Playbook
- **Score < 30**: Auto-closed as noise, no case
- **Score 30-59**: Creates case + temporary IP block (medium severity)
- **Score ≥ 60**: Creates case + permanent IP block + security notification (high severity)

### Impossible Travel Playbook
- **Score < 30**: Auto-closed, no case
- **Score 30-59**: Creates case (medium severity)
- **Score ≥ 60**: Creates case + account lock/reset recommendations (high severity)

## Populating More Cases

If you want more cases in your dashboard:

### Option 1: Re-ingest Alerts

You can reset and re-ingest:
```bash
python -m autosoc.cli reset-demo
python -m autosoc.cli run-pending-alerts --alert-type phishing
python -m autosoc.cli run-pending-alerts --alert-type outbound_beacon
python -m autosoc.cli run-pending-alerts --alert-type brute_force
```

### Option 2: Check High-Risk Demo Alerts

The demo alerts include:
- `phishing_malicious_001.json` - Should create a high-risk case
- `outbound_beacon_malicious_001.json` - Should create a critical case
- `brute_force_true_positive_001.json` - Should create a high-risk case

Make sure these are ingested and processed.

### Option 3: Manually Create Test Cases (Advanced)

You can use the API or Python to create test cases:

```python
from autosoc.db import SessionLocal
from autosoc.models import Alert, Case

db = SessionLocal()
# Get an alert
alert = db.query(Alert).first()
# Create a case
case = Case(
    alert_id=alert.id,
    case_status="NEW",
    severity="high"
)
db.add(case)
db.commit()
db.close()
```

## What You Should See in the Dashboard

### Dashboard (`/dashboard`)
- **Total Alerts**: Count of all alerts in database
- **Open Alerts**: Alerts with status != HANDLED
- **Handled Alerts**: Alerts with status = HANDLED
- **Total Cases**: Count of all cases
- **Open Cases**: Cases with status != CLOSED
- **Recent Alerts**: Last 20 alerts with scores and severities

### Cases List (`/cases`)
- List of all cases
- Case status (NEW, IN_PROGRESS, ESCALATED, CONTAINED, CLOSED)
- Case severity (low, medium, high, critical)
- Creation time
- Links to case detail pages

### Case Detail (`/cases/{id}`)
- Complete timeline of events
- Original alert data
- Enrichment results (threat intel, baselines)
- Action logs (quarantine, block, isolate, etc.)
- Score breakdown
- Analyst notes
- Ability to add notes and update status

## Troubleshooting

### Issue: No cases showing up

**Check**:
1. Did playbooks run successfully? Check for errors in terminal
2. What scores did alerts get? Low scores don't create cases
3. Are alerts in the database? Run the verify command above

**Solution**: Process alerts that should have high scores (malicious phishing, C2 beaconing, password spray)

### Issue: Dashboard shows 0 alerts

**Check**:
1. Is the database initialized?
2. Were alerts ingested?
3. Is the server connected to the right database?

**Solution**: 
```bash
python -m autosoc.cli init-db
python -m autosoc.cli ingest-demo-alerts
```

### Issue: Cases exist but timeline is empty

**Check**: Cases need action logs to show in timeline. High-risk alerts should create action logs automatically.

**Solution**: Process high-risk alerts that trigger automated actions (quarantine, block IP, isolate host)

## Quick Reference Commands

```bash
# Full workflow
python -m autosoc.cli init-db
python -m autosoc.cli ingest-demo-alerts
python -m autosoc.cli run-pending-alerts --alert-type phishing
python -m autosoc.cli run-pending-alerts --alert-type outbound_beacon
python -m autosoc.cli run-pending-alerts --alert-type brute_force

# Start server
python -m uvicorn autosoc.main:app --reload

# Verify data
python -c "from autosoc.db import SessionLocal; from autosoc.models import Alert, Case; db = SessionLocal(); print(f'Alerts: {db.query(Alert).count()}, Cases: {db.query(Case).count()}'); db.close()"
```

## Current Status

After running the commands above, you should have:
- ✅ **40 alerts** in the database
- ✅ **30+ handled alerts** (processed by playbooks)
- ✅ **1+ cases** (depending on alert scores)
- ✅ **Action logs** for automated responses
- ✅ **Dashboard populated** with statistics and recent alerts

Refresh your browser at `http://localhost:8000/dashboard` to see the updated data!

