"""Test environment: isolated SQLite files + offline keyword retriever.

Environment variables are set before any project module is imported so the
cached settings pick them up.
"""
import os
from pathlib import Path

_DATA = Path(__file__).resolve().parent.parent / "data"
_DATA.mkdir(exist_ok=True)

os.environ["RETRIEVER"] = "keyword"
os.environ["SAMPLE_APP_DB"] = str(_DATA / "test_sample_app.db")
os.environ["DATABASE_URL"] = f"sqlite:///{(_DATA / 'test_promptshield.db').as_posix()}"
os.environ["LLM_PROVIDER"] = "mock"

# Start every session with a fresh platform DB.
(_DATA / "test_promptshield.db").unlink(missing_ok=True)
