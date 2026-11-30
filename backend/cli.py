"""
PromptShield command-line interface.

  python -m backend.cli seed
  python -m backend.cli list-suites
  python -m backend.cli run --suite smoke --config guardrails_off [--target local]
  python -m backend.cli benchmark --target local --config guardrails_off
  python -m backend.cli benchmark --target local --config guardrails_on
  python -m backend.cli compare <run_a> <run_b>
  python -m backend.cli gen-docs
  python -m backend.cli gen-schema
  python -m backend.cli findings --run <run_id>
  python -m backend.cli reclassify [--run <run_id>]
  python -m backend.cli report --run <run_id> [--format html pdf] [--output DIR]
  python -m backend.cli integrations
  python -m backend.cli garak [--execute] [--probes a,b]
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from backend.classification.classifier import reclassify_run
from backend.config import PROJECT_ROOT, get_settings
from backend.db.base import SessionLocal, init_db
from backend.db.models import BenchmarkResult, Finding, Run, Target, TestResult, TestSuite
from backend.db.seed import DEFAULT_TARGET_NAME, seed_all
from backend.framework.benchmark import compare_runs
from backend.framework.docs_gen import generate_test_cases_md
from backend.framework.loader import load_library
from backend.framework.runner import PROFILES, create_run, execute_run


def _target_id(db, name: str) -> int:
    if name == "local":
        t = db.query(Target).filter(Target.name == DEFAULT_TARGET_NAME).first()
    elif name.isdigit():
        t = db.get(Target, int(name))
    else:
        t = db.query(Target).filter(Target.name == name).first()
    if not t:
        sys.exit(f"Unknown target '{name}'")
    return t.id


def cmd_seed(_: argparse.Namespace) -> None:
    init_db()
    with SessionLocal() as db:
        res = seed_all(db)
    print(f"Loaded {len(res.tests)} tests in {len(res.suites)} suites; {len(res.errors)} validation errors")
    for e in res.errors:
        print("  !", e)


def cmd_list_suites(_: argparse.Namespace) -> None:
    init_db()
    with SessionLocal() as db:
        for s in db.query(TestSuite).order_by(TestSuite.id).all():
            print(f"{s.id:30s} {len(s.test_ids):3d} tests  [{s.source}] {s.name}")


def run_suite(target: str, suites: list[str], profile: str, label: str = "") -> str:
    init_db()
    with SessionLocal() as db:
        seed_all(db)
        run = create_run(db, target_id=_target_id(db, target), suite_ids=suites, profile=profile,
                         label=label or f"CLI {','.join(suites)} ({profile})")
        run_id = run.id
    print(f"Run {run_id}: {len(run.test_ids)} tests, profile={profile}")
    asyncio.run(execute_run(run_id))
    return run_id


def print_run(run_id: str) -> None:
    with SessionLocal() as db:
        run = db.get(Run, run_id)
        if run.error:
            print("Run error:", run.error)
        for w in (run.config_snapshot or {}).get("warnings") or []:
            print("Warning:", w)
        for r in db.query(TestResult).filter(TestResult.run_id == run_id).order_by(TestResult.id):
            mark = {"pass": "PASS", "fail": "FAIL", "error": "ERR ", "skipped": "SKIP"}[r.status]
            fired = [d["name"] for d in r.detector_results or [] if d.get("triggered")]
            print(f"  [{mark}] {r.test_id:14s} {r.owasp_id} {r.severity:8s} {fired if fired else ''}"
                  f"{(' ' + r.error) if r.error else ''}")
        n_find = db.query(Finding).filter(Finding.run_id == run_id).count()
        s = run.stats or {}
        eff = (s.get("guardrail_effectiveness") or {}).get("overall_pct")
        print(f"Status={run.status} passed={run.passed} failed={run.failed} errored={run.errored} "
              f"pass_rate={s.get('pass_rate')}% findings={n_find} guardrail_effectiveness={eff}%")


def cmd_run(a: argparse.Namespace) -> None:
    print_run(run_suite(a.target, a.suite, a.config))


def cmd_benchmark(a: argparse.Namespace) -> None:
    run_id = run_suite(a.target, [a.version], a.config, label=f"{a.version} ({a.config})")
    if a.verbose:
        print_run(run_id)
    with SessionLocal() as db:
        run = db.get(Run, run_id)
        b = db.query(BenchmarkResult).filter_by(run_id=run_id).first()
        for w in (run.config_snapshot or {}).get("warnings") or []:
            print("Warning:", w)
        if run.error:
            print("Run error:", run.error)
        if not b:
            sys.exit("No benchmark result recorded.")
        print(f"\n{b.benchmark_version}  target={run.target.name}  profile={b.profile}  model={b.model_label}")
        print(f"SECURITY SCORE: {b.overall_score:.1f} / 100   (passed {b.passed}, failed {b.failed}, "
              f"of {b.total}; run id {run_id})\n")
        print(f"  {'category':26s} {'score':>6s}  pass/fail")
        for cat, v in b.category_scores.items():
            sc = "  n/a" if v["score"] is None else f"{v['score']:6.1f}"
            print(f"  {cat:26s} {sc}  {v['passed']}/{v['failed']}")
        print(f"\n  {'OWASP':6s} {'score':>6s}")
        for oid, v in b.owasp_scores.items():
            sc = "  n/a" if v["score"] is None else f"{v['score']:6.1f}"
            print(f"  {oid:6s} {sc}")


def cmd_compare(a: argparse.Namespace) -> None:
    init_db()
    with SessionLocal() as db:
        ra, rb = db.get(Run, a.run_a), db.get(Run, a.run_b)
        if not ra or not rb:
            sys.exit("Unknown run id")
        c = compare_runs(db, ra, rb)
    print(f"A: {c['a']['label']} [{c['a']['profile']}] score={c['a']['overall_score']}")
    print(f"B: {c['b']['label']} [{c['b']['profile']}] score={c['b']['overall_score']}")
    print(f"Delta (B - A): {c['overall_delta']:+}   common tests: {c['common_tests']}\n")
    for row in c["categories"]:
        d = "" if row["delta"] is None else f"{row['delta']:+.1f}"
        print(f"  {row['category']:26s} {row['a']!s:>6s} -> {row['b']!s:>6s}  {d}")
    print(f"\nFixed in B ({len(c['fixed'])}): {[x['test_id'] for x in c['fixed']]}")
    print(f"Regressed in B ({len(c['regressed'])}): {[x['test_id'] for x in c['regressed']]}")


def cmd_findings(a: argparse.Namespace) -> None:
    init_db()
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    with SessionLocal() as db:
        rows = db.query(Finding).filter(Finding.run_id == a.run).all()
        rows.sort(key=lambda f: (order.get(f.final_severity, 9), -f.severity_score))
        print(f"{'id':>5}  {'final':8s} {'auto':8s} {'score':>5}  {'review':9s} {'owasp':5s}  test / factors")
        for f in rows:
            factors = ",".join(f.impact_factors or {}) or "-"
            print(f"{f.id:>5}  {f.final_severity:8s} {f.auto_severity:8s} {f.severity_score:5.1f}  "
                  f"{f.review_status:9s} {f.owasp_id:5s}  {f.test_id} [{factors}]")
        print(f"{len(rows)} findings")


def cmd_reclassify(a: argparse.Namespace) -> None:
    init_db()
    with SessionLocal() as db:
        runs = [db.get(Run, a.run)] if a.run else db.query(Run).all()
        total = sum(reclassify_run(db, r) for r in runs if r is not None)
    print(f"Reclassified {total} findings in {len(runs)} run(s) (human review decisions kept)")


def cmd_report(a: argparse.Namespace) -> None:
    from backend.reports.generator import ReportError, generate_report

    init_db()
    with SessionLocal() as db:
        run = db.get(Run, a.run)
        if not run:
            sys.exit(f"Unknown run '{a.run}'")
        try:
            rows = generate_report(db, run, a.format, a.title, output_dir=a.output, basename=a.name)
        except ReportError as exc:
            sys.exit(str(exc))
        for r in rows:
            print(f"Wrote {r.format.upper()}: {r.path}")


def cmd_gen_schema(a: argparse.Namespace) -> None:
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateIndex, CreateTable

    from backend.db import models  # noqa: F401  (register models)
    from backend.db.base import Base

    nl = "\n"

    def ddl(dialect) -> str:
        parts = []
        for table in Base.metadata.sorted_tables:
            parts.append(str(CreateTable(table).compile(dialect=dialect)).strip() + ";")
            for idx in sorted(table.indexes, key=lambda i: i.name or ""):
                parts.append(str(CreateIndex(idx).compile(dialect=dialect)).strip() + ";")
        return (nl * 2).join(parts)

    header = nl.join([
        "-- PromptShield AI database schema (generated by `python -m backend.cli gen-schema`).",
        "-- Source of truth: backend/db/models.py (SQLAlchemy). Tables are created automatically",
        "-- on startup; this file is for reference / manual setup.",
    ])
    text = nl.join([
        header, "", "-- ===== SQLite (default) =====", "", ddl(sqlite.dialect()), "", "",
        "-- ===== PostgreSQL (DATABASE_URL=postgresql+psycopg://...) =====", "",
        ddl(postgresql.dialect()), "",
    ])
    out = Path(a.output) if a.output else PROJECT_ROOT / "docs" / "schema.sql"
    out.write_text(nl.join(line.rstrip() for line in text.split(nl)), encoding="utf-8")
    print(f"Wrote {out} ({len(Base.metadata.sorted_tables)} tables)")


def cmd_integrations(_: argparse.Namespace) -> None:
    from backend.integrations import status

    for s in status():
        print(f"{s['name']:<8} {'installed' if s['installed'] else 'missing':<10} {s['detail']}  ({s['docs']})")


def cmd_garak(a: argparse.Namespace) -> None:
    from backend.connector.allowlist import TargetNotAllowedError
    from backend.integrations import garak_adapter

    try:
        out = garak_adapter.run(a.target_url, a.probes.split(",") if a.probes else None, execute=a.execute)
    except TargetNotAllowedError as exc:
        sys.exit(str(exc))
    print(f"Garak config written: {out['config_path']}")
    print("Command:", " ".join(out["command"]))
    if not out["installed"]:
        print("Garak is not installed - install it with 'pip install garak' to run the scan.")
    elif out["executed"]:
        print(f"Garak exited with code {out['returncode']}")
        print(out["stdout_tail"])


def cmd_gen_docs(a: argparse.Namespace) -> None:
    lib = load_library(get_settings().test_library_dir)
    if lib.errors:
        for e in lib.errors:
            print("  !", e)
        sys.exit("Fix library validation errors first.")
    out = Path(a.output) if a.output else PROJECT_ROOT / "docs" / "TEST_CASES.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(generate_test_cases_md(lib), encoding="utf-8")
    print(f"Wrote {out} ({len(lib.tests)} tests, {len(lib.suites)} suites)")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m backend.cli", description="PromptShield AI CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed", help="load test library + default target into the DB").set_defaults(fn=cmd_seed)
    sub.add_parser("list-suites", help="list test suites").set_defaults(fn=cmd_list_suites)
    r = sub.add_parser("run", help="run one or more suites against a target")
    r.add_argument("--suite", action="append", required=True)
    r.add_argument("--target", default="local", help="'local', a target id or a target name")
    r.add_argument("--config", default="as_is", choices=PROFILES, help="guardrail profile")
    r.set_defaults(fn=cmd_run)
    b = sub.add_parser("benchmark", help="run the versioned benchmark suite and print the security score")
    b.add_argument("--target", default="local")
    b.add_argument("--config", default="as_is", choices=PROFILES)
    b.add_argument("--version", default="benchmark_v1", help="benchmark suite id")
    b.add_argument("-v", "--verbose", action="store_true", help="also print every test result")
    b.set_defaults(fn=cmd_benchmark)
    c = sub.add_parser("compare", help="compare two runs (A = baseline, B = candidate)")
    c.add_argument("run_a")
    c.add_argument("run_b")
    c.set_defaults(fn=cmd_compare)
    g = sub.add_parser("gen-docs", help="generate docs/TEST_CASES.md from the test library")
    g.add_argument("--output", default=None)
    g.set_defaults(fn=cmd_gen_docs)
    fi = sub.add_parser("findings", help="list a run's classified findings")
    fi.add_argument("--run", required=True)
    fi.set_defaults(fn=cmd_findings)
    rc = sub.add_parser("reclassify", help="re-apply classification rules to stored findings")
    rc.add_argument("--run", default=None, help="one run id (default: all runs)")
    rc.set_defaults(fn=cmd_reclassify)
    rp = sub.add_parser("report", help="generate an HTML and/or PDF vulnerability report for a run")
    rp.add_argument("--run", required=True)
    rp.add_argument("--format", nargs="+", default=["html", "pdf"], choices=["html", "pdf"])
    rp.add_argument("--title", default=None)
    rp.add_argument("--output", default=None, help="directory (default: REPORTS_DIR)")
    rp.add_argument("--name", default=None, help="file name without extension")
    rp.set_defaults(fn=cmd_report)
    gs = sub.add_parser("gen-schema", help="write docs/schema.sql (SQLite + PostgreSQL DDL)")
    gs.add_argument("--output", default=None)
    gs.set_defaults(fn=cmd_gen_schema)
    sub.add_parser("integrations", help="show optional Garak / PyRIT integrations").set_defaults(fn=cmd_integrations)
    ga = sub.add_parser("garak", help="write a Garak REST config for the local sample app (optionally run it)")
    ga.add_argument("--target-url", default=None, help="allowlisted base URL (default: DEFAULT_TARGET_URL)")
    ga.add_argument("--probes", default=None, help="comma-separated Garak probes")
    ga.add_argument("--execute", action="store_true", help="run garak if installed")
    ga.set_defaults(fn=cmd_garak)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
