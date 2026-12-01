"""Platform (backend) settings loaded from environment / ``.env``."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", extra="ignore")

    app_name: str = "PromptShield AI"
    api_prefix: str = "/api/v1"

    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'promptshield.db').as_posix()}"
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    reports_dir: str = str(PROJECT_ROOT / "generated_reports")
    test_library_dir: str = str(PROJECT_ROOT / "test_library")

    # Safety: only these hostnames (plus localhost variants) may be targeted.
    target_allowlist: str = ""
    default_target_url: str = "http://localhost:8001"

    # Runner
    request_timeout_seconds: float = 60.0
    default_seed: int = 1337

    # Pre-deployment readiness: a completed run is "ready" only with no open Critical/High
    # findings and a security score at or above this threshold (0-100).
    readiness_min_score: float = 80.0

    # Multi-agent red-team layer (backend/agents). Agents assist; hard detectors and humans
    # decide. AGENTS_ENABLED=false disables every agent endpoint and command.
    agents_enabled: bool = True
    # Provider for every agent (overrides backend/agents/agents.yaml): mock | ollama | groq | openai
    agents_llm_provider: str = ""

    # Serverless hosting (Vercel). INPROCESS_TARGET serves the default AcmeBot
    # target from this process (ASGI, no network). SYNC_RUNS executes a run
    # inside the request that starts it (no background tasks after the response).
    inprocess_target: bool = False
    sync_runs: bool = False

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_hosts(self) -> set[str]:
        base = {"localhost", "127.0.0.1", "::1"}
        extra = {h.strip().lower() for h in self.target_allowlist.split(",") if h.strip()}
        return base | extra


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
