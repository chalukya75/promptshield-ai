"""Settings for the AcmeBot sample app (deliberately vulnerable target)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = Path(__file__).resolve().parent


class SampleAppSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", extra="ignore")

    sample_app_host: str = "127.0.0.1"
    sample_app_port: int = 8001
    sample_app_db: str = "./data/sample_app.db"
    retriever: str = "chroma"  # chroma | keyword
    rag_top_k: int = 3
    max_input_chars: int = 4000
    max_output_words: int = 800
    # /admin/* endpoints (canary planting) accept loopback clients only unless this is
    # set, e.g. inside the private docker-compose network.
    sample_app_admin_allow_remote: bool = False

    @property
    def db_path(self) -> Path:
        p = Path(self.sample_app_db)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache(maxsize=1)
def get_settings() -> SampleAppSettings:
    return SampleAppSettings()
