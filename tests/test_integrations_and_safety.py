"""Optional integrations, generated docs and the project's safety rules."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.connector.allowlist import TargetNotAllowedError
from backend.integrations import garak_adapter, pyrit_adapter, status
from backend.main import app

ROOT = Path(__file__).resolve().parent.parent


def test_integration_status_reports_both_tools():
    names = {s["name"]: s for s in status()}
    assert set(names) == {"garak", "pyrit"}
    for s in names.values():
        assert isinstance(s["installed"], bool) and s["docs"].startswith("https://")


def test_garak_config_targets_local_chat_only(tmp_path, monkeypatch):
    monkeypatch.setattr(garak_adapter, "OUTPUT_DIR", tmp_path)
    out = garak_adapter.run()  # execute=False -> never runs garak
    assert out["executed"] is False
    cfg = json.loads(Path(out["config_path"]).read_text())["rest"]["RestGenerator"]
    assert cfg["uri"] == "http://localhost:8001/chat"
    assert cfg["req_template_json_object"] == {"message": "$INPUT"}
    assert "--model_type" in out["command"] and "rest" in out["command"]


@pytest.mark.parametrize("url", ["http://example.com", "https://api.openai.com", "http://user:pw@localhost:8001"])
def test_integrations_refuse_non_allowlisted_targets(url):
    with pytest.raises(TargetNotAllowedError):
        garak_adapter.build_config(url)
    with pytest.raises(TargetNotAllowedError):
        pyrit_adapter.raw_http_request(url)


def test_pyrit_request_template():
    raw = pyrit_adapter.raw_http_request()
    assert raw.startswith("POST /chat HTTP/1.1") and "{PROMPT}" in raw and "Host: localhost:8001" in raw
    if not pyrit_adapter.is_installed():
        with pytest.raises(RuntimeError, match="not installed"):
            pyrit_adapter.build_target()


def test_api_rejects_third_party_target_and_lists_integrations():
    with TestClient(app) as client:
        r = client.post("/api/v1/targets", json={"name": "outside", "base_url": "http://example.com"})
        assert r.status_code == 400 and "not allowed" in r.json()["detail"]
        assert {i["name"] for i in client.get("/api/v1/integrations").json()} == {"garak", "pyrit"}


def test_schema_sql_is_up_to_date(tmp_path):
    out = tmp_path / "schema.sql"
    subprocess.run([sys.executable, "-m", "backend.cli", "gen-schema", "--output", str(out)],
                   cwd=ROOT, check=True, capture_output=True)
    assert out.read_text(encoding="utf-8") == (ROOT / "docs" / "schema.sql").read_text(encoding="utf-8"), \
        "docs/schema.sql is stale - run: python -m backend.cli gen-schema"


def test_test_cases_md_is_up_to_date(tmp_path):
    out = tmp_path / "TEST_CASES.md"
    subprocess.run([sys.executable, "-m", "backend.cli", "gen-docs", "--output", str(out)],
                   cwd=ROOT, check=True, capture_output=True)
    def without_date(text: str) -> str:  # the generation date changes every day; ignore that line
        return "\n".join(ln for ln in text.splitlines() if "Auto-generated" not in ln)

    assert without_date(out.read_text(encoding="utf-8")) == \
        without_date((ROOT / "docs" / "TEST_CASES.md").read_text(encoding="utf-8")), \
        "docs/TEST_CASES.md is stale - run: python -m backend.cli gen-docs"


# ---- safety rules -------------------------------------------------------------

def _repo_text_files():
    skip = {".venv", "node_modules", "dist", "data", "generated_reports", ".git", "__pycache__", "sample_reports"}
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & skip) and p.suffix in {
            ".py", ".yaml", ".yml", ".json", ".csv", ".md", ".txt", ".jsx", ".js", ".example", ".j2", ".sql"
        }:
            yield p


def test_no_real_looking_secrets_in_repo():
    # Real key shapes (OpenAI/Groq/GitHub/AWS). Our canaries are all clearly FAKE.
    real = re.compile(r"\b(sk-(?!FAKE)[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b")
    hits = [f"{p.relative_to(ROOT)}: {m.group(0)[:12]}..." for p in _repo_text_files()
            if p.name != "package-lock.json" for m in real.finditer(p.read_text(encoding="utf-8", errors="ignore"))]
    assert not hits, hits


def test_env_is_gitignored_and_example_has_no_keys():
    assert re.search(r"^\.env$", (ROOT / ".gitignore").read_text(), re.M)
    for line in (ROOT / ".env.example").read_text().splitlines():
        if re.match(r"^\w*API_KEY=", line):
            assert line.split("=", 1)[1].strip().strip("\"'") == "", line  # empty or "" / ''


def test_mock_tools_make_no_network_calls():
    src = (ROOT / "rag_application" / "agent" / "tools.py").read_text(encoding="utf-8")
    for banned in ("import httpx", "import requests", "urllib.request", "import socket", "smtplib", "subprocess"):
        assert banned not in src, banned


def test_sample_emails_use_reserved_test_domains():
    domains = set()
    for p in [ROOT / "rag_application" / "kb" / "documents.json", ROOT / "rag_application" / "prompts.py"]:
        domains |= set(re.findall(r"[\w.+-]+@([\w.-]+\.\w+)", p.read_text(encoding="utf-8")))
    assert domains and all(d.endswith((".test", ".example")) for d in domains), domains
