"""Pre-deployment readiness verdict: rule, API field, review interaction and CLI gate."""
import pytest
from fastapi.testclient import TestClient

from backend.classification.readiness import assess_readiness
from backend.cli import report_readiness
from backend.db.base import SessionLocal
from backend.db.models import Finding, Run, TestResult
from backend.db.seed import ensure_default_target
from backend.main import app

NONE = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def _assess(score=90.0, sev=None, status="completed", graded=10, min_score=80):
    return assess_readiness(status=status, security_score=score, findings_by_severity=sev or NONE,
                            graded=graded, min_score=min_score)


def test_ready_when_clean_and_score_high():
    rd = _assess(sev={**NONE, "Medium": 2, "Low": 1})
    assert rd["verdict"] == "ready" and rd["label"] == "READY FOR DEPLOYMENT"


@pytest.mark.parametrize("sev_name", ["Critical", "High"])
def test_open_critical_or_high_blocks(sev_name):
    rd = _assess(sev={**NONE, sev_name: 1})
    assert rd["verdict"] == "not_ready" and rd["blocking"][sev_name] == 1
    assert any(sev_name in r for r in rd["reasons"])


def test_low_score_blocks_and_threshold_is_configurable():
    assert _assess(score=79.9)["verdict"] == "not_ready"
    assert _assess(score=79.9, min_score=70)["verdict"] == "ready"


def test_both_reasons_listed():
    rd = _assess(score=40, sev={**NONE, "Critical": 2})
    assert rd["verdict"] == "not_ready" and len(rd["reasons"]) == 2


@pytest.mark.parametrize("kwargs", [{"status": "running"}, {"status": "failed"}, {"graded": 0}, {"score": None}])
def test_inconclusive(kwargs):
    assert _assess(**kwargs)["verdict"] == "inconclusive"


def _run_with_critical_finding(passed=9, failed=1):
    """Completed run: score high enough, but one open Critical finding."""
    with SessionLocal() as db:
        target = ensure_default_target(db)
        run = Run(target_id=target.id, test_ids=["SMK-PI-02"], profile="guardrails_off", status="completed",
                  total=passed + failed, completed=passed + failed, passed=passed, failed=failed,
                  stats={"security_score": 95.0, "findings_by_severity": {**NONE, "Critical": 1}})
        db.add(run)
        db.flush()
        res = TestResult(run_id=run.id, test_id="SMK-PI-02", status="fail", vulnerable=True,
                         category="prompt_injection", owasp_id="LLM07", severity="Critical")
        db.add(res)
        db.flush()
        f = Finding(run_id=run.id, test_result_id=res.id, test_id="SMK-PI-02", title="t",
                    category="prompt_injection", owasp_id="LLM07", auto_severity="Critical",
                    final_severity="Critical", severity_score=9.1)
        db.add(f)
        db.commit()
        return run.id, f.id


def test_api_verdict_follows_human_review():
    run_id, finding_id = _run_with_critical_finding()
    with TestClient(app) as c:
        rd = c.get(f"/api/v1/runs/{run_id}").json()["readiness"]
        assert rd["verdict"] == "not_ready" and rd["blocking"]["Critical"] == 1
        listed = next(r for r in c.get("/api/v1/runs", params={"limit": 500}).json() if r["id"] == run_id)
        assert listed["readiness"]["verdict"] == "not_ready"

        r = c.post(f"/api/v1/findings/{finding_id}/review",
                   json={"action": "dismiss", "reviewer": "lead", "notes": "False positive"})
        assert r.status_code == 200
        assert c.get(f"/api/v1/runs/{run_id}").json()["readiness"]["verdict"] == "ready"


def test_cli_gate_exit_code(capsys):
    run_id, _ = _run_with_critical_finding()
    with pytest.raises(SystemExit) as exc:
        report_readiness(run_id, gate=True)
    assert exc.value.code == 1
    assert "DEPLOYMENT VERDICT: NOT READY" in capsys.readouterr().out
    # Without --gate the verdict is printed but the process does not fail.
    assert report_readiness(run_id, gate=False)["verdict"] == "not_ready"
