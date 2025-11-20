"""
Command-line interface for the AutoSOC Playbook Engine.

This module provides Typer-based CLI commands for managing alerts, running playbooks,
and performing administrative tasks.
"""

from contextlib import contextmanager
from pathlib import Path
from typing import Generator

import typer
from sqlalchemy.orm import Session

from autosoc.config import get_settings
from autosoc.db import Base, SessionLocal, engine
from autosoc.ingestors.file_ingestor import create_alerts_from_files
from autosoc.logging_config import get_logger
from autosoc.services.playbook_runner import run_all_pending_playbooks

app = typer.Typer(help="CLI for the AutoSOC Playbook Engine.")
logger = get_logger(__name__)
settings = get_settings()


@contextmanager
def get_db_session() -> Generator[Session, None, None]:
    """
    Context manager for database sessions.

    Yields a database session and ensures it is closed after use.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.command("init-db")
def init_db() -> None:
    """
    Initialize the database schema (create all tables).
    """
    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Database initialized.")
        typer.echo("Database initialized successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}", exc_info=True)
        typer.echo(f"Error initializing database: {e}", err=True)
        raise typer.Exit(1)


@app.command("ingest-demo-alerts")
def ingest_demo_alerts() -> None:
    """
    Ingest demo alerts from the examples/alerts folder into the database.

    Uses alert_type-specific subfolders.
    """
    alerts_root = Path(settings.ALERTS_FOLDER)

    # Define mapping of alert types to subfolder names
    alert_type_folders = {
        "phishing": "phishing",
        "impossible_travel": "impossible_travel",
        "outbound_beacon": "outbound_beacon",
        "brute_force": "brute_force",
    }

    total_ingested = 0

    with get_db_session() as db:
        typer.echo(f"Ingesting alerts from: {alerts_root}")

        # Process each alert type
        for alert_type, subfolder in alert_type_folders.items():
            folder = alerts_root / subfolder

            if not folder.exists():
                logger.warning(f"Folder does not exist: {folder}, skipping")
                continue

            try:
                count = create_alerts_from_files(db, folder, alert_type)
                typer.echo(f"Ingested {count} {alert_type} alerts from {folder}")
                total_ingested += count
            except Exception as e:
                logger.error(
                    f"Error ingesting {alert_type} alerts from {folder}: {e}",
                    exc_info=True,
                )
                typer.echo(
                    f"Error ingesting {alert_type} alerts from {folder}: {e}",
                    err=True,
                )
                continue

        # Print total summary
        typer.echo(f"\nTotal alerts ingested: {total_ingested}")


@app.command("run-pending-alerts")
def run_pending_alerts(
    alert_type: str = typer.Option(
        None,
        "--alert-type",
        "-t",
        help="Optional alert type filter (e.g., 'phishing').",
    ),
) -> None:
    """
    Run playbooks for all pending alerts (status='NEW').

    Optionally filter by alert_type.
    """
    with get_db_session() as db:
        try:
            count = run_all_pending_playbooks(db, alert_type=alert_type)
            typer.echo(f"Processed {count} alert(s)")
            logger.info(f"CLI: Processed {count} alert(s)")
        except Exception as e:
            logger.error(f"Error running pending alerts: {e}", exc_info=True)
            typer.echo(f"Error running pending alerts: {e}", err=True)
            raise typer.Exit(1)


@app.command("reset-demo")
def reset_demo() -> None:
    """
    Reset the demo environment:

    - Drop and recreate the database schema.

    - Ingest demo alerts.

    - (Does NOT run playbooks automatically; user can choose when to process.)
    """
    try:
        # Drop all tables
        typer.echo("Dropping all tables...")
        Base.metadata.drop_all(bind=engine)
        logger.info("Dropped all database tables")

        # Recreate all tables
        typer.echo("Creating database schema...")
        Base.metadata.create_all(bind=engine)
        logger.info("Database schema recreated")

        typer.echo("Database reset complete.")

        # Ingest demo alerts
        typer.echo("\nIngesting demo alerts...")
        ingest_demo_alerts()

        typer.echo("\nDemo environment reset complete. Use 'run-pending-alerts' to process alerts.")
        logger.info("Demo environment reset complete")

    except Exception as e:
        logger.error(f"Error resetting demo environment: {e}", exc_info=True)
        typer.echo(f"Error resetting demo environment: {e}", err=True)
        raise typer.Exit(1)


# Allow running as both a script and a module
# When run as: python -m autosoc.cli, __name__ is "__main__" (Python sets it)
# When run as: python cli.py, __name__ is "__main__"
if __name__ == "__main__":
    import sys
    # When running as a module with -m, sys.argv looks like:
    # ['path/to/python.exe', '-m', 'autosoc.cli', 'ingest-demo-alerts']
    # Typer needs sys.argv[0] to be the program name (can be anything)
    # and the rest to be the command and arguments
    if len(sys.argv) > 2 and sys.argv[1] == "-m":
        # Running as module: set argv[0] to a simple name, keep the command and args
        sys.argv = ["autosoc"] + sys.argv[3:]
    app()

