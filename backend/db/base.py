"""SQLAlchemy engine/session setup. SQLite by default, PostgreSQL via DATABASE_URL."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import PROJECT_ROOT, get_settings


class Base(DeclarativeBase):
    """Declarative base for all platform tables."""


def _make_engine():
    url = get_settings().database_url
    connect_args: dict = {}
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
    return create_engine(url, connect_args=connect_args, future=True)


engine = _make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables (idempotent)."""
    from backend.db import models  # noqa: F401  (register models)

    Base.metadata.create_all(bind=engine)
