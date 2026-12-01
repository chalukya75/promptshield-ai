"""
Serverless hosting helpers.

Imported by api/index.py BEFORE any module that reads settings or creates the
database engine, so it must not import anything from the backend itself.
"""
from __future__ import annotations

from collections.abc import Mapping

PG_PREFIXES = ("postgres://", "postgresql://", "postgresql+")


def shared_database_url(environ: Mapping[str, str]) -> str | None:
    """The Postgres URL a hosting platform provides, if any.

    Vercel's Neon / Postgres integrations set DATABASE_URL and POSTGRES_URL (the pooled
    connection), optionally with a custom prefix such as STORAGE_DATABASE_URL. Unpooled
    variants (DATABASE_URL_UNPOOLED, POSTGRES_URL_NON_POOLING) are deliberately not used.
    """
    for name in ("DATABASE_URL", "POSTGRES_URL"):
        if environ.get(name, "").startswith(PG_PREFIXES):
            return environ[name]
    for name in sorted(environ):
        if name.endswith(("_DATABASE_URL", "_POSTGRES_URL")) and environ[name].startswith(PG_PREFIXES):
            return environ[name]
    return None
