"""
SQLAlchemy database configuration and session management.

This module sets up the database engine, session factory, and declarative base
for ORM models. It also provides a FastAPI dependency for obtaining database sessions.
"""

from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from autosoc.config import get_settings

# Get settings at module import time
settings = get_settings()

# Use absolute path for database URL to ensure it works regardless of working directory
# This fixes the issue where the server might run from a different working directory
try:
    database_url = settings.get_database_url()
except Exception:
    # Fallback to original relative path if method doesn't exist (backward compatibility)
    database_url = settings.DATABASE_URL

# Create engine with SQLite-specific connection args if needed
connect_args = (
    {"check_same_thread": False} if database_url.startswith("sqlite") else {}
)

engine = create_engine(
    database_url,
    connect_args=connect_args,
    future=True,
)

# Create session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    future=True,
)

# Declarative base for ORM models
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields a SQLAlchemy session and ensures it is closed.

    Usage:
        def endpoint(db: Session = Depends(get_db)):
            ...

    Yields:
        Session: A SQLAlchemy database session.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

