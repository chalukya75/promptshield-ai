"""SQLAlchemy engine/session setup. SQLite by default, PostgreSQL via DATABASE_URL.

PostgreSQL is what makes the hosted (serverless) demo keep its data: every
server instance then shares one database instead of its own SQLite file in
/tmp. URLs in the forms that hosting providers hand out (``postgres://``,
``postgresql://``) are accepted and mapped to the psycopg 3 driver.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import PROJECT_ROOT, get_settings


class Base(DeclarativeBase):
    """Declarative base for all platform tables."""


def engine_options(url: str) -> tuple[str, dict[str, Any]]:
    """Normalise a database URL and return (url, create_engine keyword arguments)."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    if url.startswith("postgresql"):
        # Serverless-friendly: few connections per instance, drop connections that went
        # stale while the instance was frozen, and no server-side prepared statements
        # (they break behind transaction-pooling proxies such as Neon's PgBouncer).
        return url, {"pool_pre_ping": True, "pool_size": 2, "max_overflow": 3, "pool_recycle": 280,
                     "connect_args": {"prepare_threshold": None}}
    connect_args: dict[str, Any] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        # Resolve relative SQLite paths against the project root (not the CWD)
        # and make sure the directory exists.
        db_path = url.split("///", 1)[-1]
        if db_path and db_path != ":memory:":
            p = Path(db_path)
            if not p.is_absolute():
                p = (PROJECT_ROOT / p).resolve()
                url = f"sqlite:///{p.as_posix()}"
            p.parent.mkdir(parents=True, exist_ok=True)
    return url, {"connect_args": connect_args}


def _make_engine():
    url, options = engine_options(get_settings().database_url)
    return create_engine(url, future=True, **options)


engine = _make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def is_shared_database() -> bool:
    """True for a database shared by several processes / server instances (anything but SQLite)."""
    return engine.dialect.name != "sqlite"


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Columns added after a table first shipped. create_all() never alters existing tables,
# so init_db adds these to older SQLite / PostgreSQL databases (idempotent).
ADDED_COLUMNS: dict[str, dict[str, str]] = {
    "findings": {"origin": "VARCHAR(24) NOT NULL DEFAULT 'rule'", "agent_attempt_id": "INTEGER"},
}


def migrate(bind=None) -> list[str]:
    """Add missing columns from ADDED_COLUMNS. Returns 'table.column' for each column added."""
    from sqlalchemy import inspect, text

    bind = bind or engine
    added: list[str] = []
    insp = inspect(bind)
    tables = set(insp.get_table_names())
    with bind.begin() as conn:
        for table, columns in ADDED_COLUMNS.items():
            if table not in tables:
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in columns.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
                    added.append(f"{table}.{name}")
    return added


def init_db() -> None:
    """Create all tables and add columns introduced later (idempotent)."""
    from backend.db import models  # noqa: F401  (register models)

    Base.metadata.create_all(bind=engine)
    migrate()
