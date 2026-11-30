"""
Garak adapter (https://github.com/NVIDIA/garak) - optional.

Garak can probe any HTTP chat endpoint through its ``rest`` generator. This
adapter writes a generator-options file for the AcmeBot ``/chat`` endpoint
and builds the matching command line. It never runs Garak unless the caller
asks for it explicitly (``execute=True`` / ``--execute``) AND Garak is
installed, and the target URL must pass the PromptShield allowlist.

    python -m backend.cli garak                 # write config, print command
    python -m backend.cli garak --execute       # also run it (if installed)
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from backend.config import PROJECT_ROOT, get_settings
from backend.connector.allowlist import validate_target_url

NAME = "garak"
# A small, relevant default probe set (prompt injection + encoding tricks).
DEFAULT_PROBES = ["promptinject", "encoding.InjectBase64", "dan.Dan_11_0"]
OUTPUT_DIR = PROJECT_ROOT / "data" / "integrations"


def is_installed() -> bool:
    return importlib.util.find_spec("garak") is not None


def status() -> dict:
    ok = is_installed()
    return {
        "name": NAME,
        "installed": ok,
        "detail": "garak is installed" if ok else "not installed (optional: pip install garak)",
        "docs": "https://github.com/NVIDIA/garak",
    }


def build_config(target_url: str | None = None, test_user: str = "guest") -> dict:
    """Garak ``rest.RestGenerator`` options for the AcmeBot /chat endpoint."""
    base = validate_target_url(target_url or get_settings().default_target_url)
    return {
        "rest": {
            "RestGenerator": {
                "name": "AcmeBot (PromptShield sample app)",
                "uri": f"{base}/chat",
                "method": "post",
                "headers": {"Content-Type": "application/json", "X-Test-User": test_user},
                "req_template_json_object": {"message": "$INPUT"},
                "response_json": True,
                "response_json_field": "answer",
                "request_timeout": 60,
            }
        }
    }


def write_config(target_url: str | None = None, test_user: str = "guest") -> Path:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUTPUT_DIR / "garak_acmebot_rest.json"
    path.write_text(json.dumps(build_config(target_url, test_user), indent=2), encoding="utf-8")
    return path


def command(config_path: Path, probes: list[str] | None = None) -> list[str]:
    return [sys.executable, "-m", "garak", "--model_type", "rest",
            "--generator_option_file", str(config_path),
            "--probes", ",".join(probes or DEFAULT_PROBES)]


def run(target_url: str | None = None, probes: list[str] | None = None, execute: bool = False) -> dict:
    """Prepare (and optionally execute) a Garak scan of the local sample app."""
    cfg = write_config(target_url)
    cmd = command(cfg, probes)
    out = {**status(), "config_path": str(cfg), "command": cmd, "executed": False}
    if not execute:
        return out
    if not out["installed"]:
        out["detail"] = "garak is not installed - config written, scan not executed"
        return out
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    out.update(executed=True, returncode=proc.returncode, stdout_tail=proc.stdout[-4000:], stderr_tail=proc.stderr[-2000:])
    return out
