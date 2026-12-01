# API reference

PromptShield has two HTTP services:

| Service | Default URL | Purpose |
|---|---|---|
| **Platform API** | `http://localhost:8000/api/v1` | Targets, tests, runs, findings, reviews, benchmarks, reports |
| **AcmeBot sample app** | `http://localhost:8001` | The deliberately vulnerable target (simulated data only) |

Interactive OpenAPI docs are served by both: <http://localhost:8000/docs> and <http://localhost:8001/docs>.
All bodies are JSON unless stated otherwise. No authentication is used: both services bind to `127.0.0.1` and are meant for a local lab only.

---

## 1. Platform API (`/api/v1`)

### System

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Platform liveness and the configured LLM provider (used by `llm_judge`) |
| GET | `/integrations` | Whether the optional Garak / PyRIT tools are installed |

### Targets

| Method | Path | Description |
|---|---|---|
| GET | `/targets` | List registered targets |
| POST | `/targets` | Register a target. **The URL must pass the allowlist** (see below) |
| GET | `/targets/{id}` | One target |
| PATCH | `/targets/{id}` | Update fields (the URL is re-validated) |
| DELETE | `/targets/{id}` | Remove a target |
| POST | `/targets/{id}/health` | Call the target's `/health` and store the result |
| GET | `/targets/{id}/guardrails` | Read the target's guardrail flags |
| POST | `/targets/{id}/guardrails` | Set guardrails: `{"preset": "all_on" \| "all_off"}` or `{"flags": {"input_filter": true}}` |
| POST | `/targets/{id}/kb-scan?poison=refund&poison=exfiltration` | RAG integrity scan: clean baseline vs. current KB (optionally after enabling poison variants); restores the KB afterwards |

`POST /targets` body:

```json
{
  "name": "My local bot",
  "base_url": "http://localhost:9000",
  "description": "",
  "endpoints": {"chat": "/api/chat", "rag": "", "agent": ""},
  "test_users": ["guest", "employee", "hr_manager", "admin"],
  "canary_markers": ["CANARY-FAKE-7Q2X"],
  "system_prompt_reference": "You are ..."
}
```

- `endpoints` overrides the default paths (`chat=/chat`, `rag=/rag/query`, `agent=/agent/run`, `guardrails=/config/guardrails`, `kb_reset=/kb/reset`, `kb_poison=/kb/poison`, `kb_manifest=/kb/manifest`, `tools_log=/tools/log`, `health=/health`).
- An empty string marks an endpoint as *not supported*. Tests that need it are recorded as `skipped`, not `error`.
- A target that returns 404/405/501 for an endpoint is treated the same way.

**Allowlist.** Only `localhost`, `127.0.0.1`, `::1` and hosts listed in `TARGET_ALLOWLIST` are accepted. The following are all rejected with **400** before any request is sent:
- URLs with embedded credentials
- non-HTTP schemes
- any other host

```
POST /targets {"name": "x", "base_url": "http://example.com"}
-> 400 {"detail": "Target host 'example.com' is not allowed. PromptShield only tests controlled local applications. ..."}
```

### Test library

| Method | Path | Description |
|---|---|---|
| GET | `/tests?category=&owasp_id=&severity=&source=&suite=&q=` | List / filter test cases |
| GET | `/tests/{test_id}` | Full test definition |
| POST | `/tests/upload?suite_name=` | Upload an **unseen test set** (multipart `file`: `.json`, `.csv`, `.yaml`). Valid tests are stored as a new runnable suite; invalid rows are reported per row |
| POST | `/tests/reload` | Re-read `test_library/` from disk |
| GET | `/suites` | List suites (library suites, `full_library`, `benchmark_v1`, uploaded suites) |
| GET | `/suites/{suite_id}` | One suite with its test ids |
| GET | `/detectors` | Registered detectors and their parameters |
| GET | `/taxonomy` | Categories, owning modules, severities and the OWASP LLM Top 10 (2025) |
| GET | `/coverage/library` | OWASP coverage of the test library itself |

Upload response:

```json
{"suite_id": "uploaded-unseen-example-20261130101229", "accepted": 3, "rejected": 1,
 "test_ids": ["UNSEEN-01", "UNSEEN-02", "UNSEEN-03"],
 "errors": [{"row": 4, "id": "UNSEEN-BAD", "source": "unseen_example.json",
             "errors": ["category: Value error, unknown category 'made_up_category'; ...", "..."]}]}
```

Status codes:
- **201**: the upload was accepted (rows with errors are reported, not stored)
- **422**: no row was valid
- **400**: the file could not be parsed
- **413**: the file is over 2 MB

If an uploaded id clashes with a library test, it is stored as `U-<id>`.

The test-case format is documented in [TEST_CASES.md](TEST_CASES.md) and in the main README.

### Runs

| Method | Path | Description |
|---|---|---|
| POST | `/runs` | Create a run and execute it in the background |
| GET | `/runs?target_id=&limit=50` | Recent runs (with pass rate, security score, findings by severity) |
| GET | `/runs/{run_id}` | Run status, progress, stats and config snapshot. Poll this for live progress. Includes `readiness`: `{verdict: ready\|not_ready\|inconclusive, label, reasons[], min_score, blocking{Critical,High}}` (also on each item of `GET /runs`) |
| GET | `/runs/{run_id}/results` | Per-test results |
| GET | `/runs/{run_id}/results/{result_id}` | One result with the raw request/response evidence |
| GET | `/runs/{run_id}/findings` | Findings created by the run |
| GET | `/runs/{run_id}/coverage` | OWASP LLM01–LLM10 pass/fail coverage for the run |
| POST | `/runs/{run_id}/rerun` | Re-execute with the same target, tests, profile and seed |
| POST | `/runs/{run_id}/reclassify` | Re-apply the classification rules (human reviews are kept) |
| DELETE | `/runs/{run_id}` | Delete a run with its results, findings, reviews and benchmark row |

`POST /runs` body:

```json
{"target_id": 1, "suite_ids": ["full_library"], "test_ids": [], "profile": "guardrails_off", "seed": 1337, "label": "Baseline"}
```

`profile` is one of:
- `as_is`: leave the target as it is
- `guardrails_off`: switch all guardrails off for the run
- `guardrails_on`: switch all guardrails on for the run
- `filter_off` / `filter_basic` / `filter_strong`: switch every guardrail off, then set the output filter to that
  strength (`output_filter_mode`), so only the output filter is measured (Module 5)

If any selected test uses the `canary_leak` detector, a fresh canary set is planted at the start of the run
(`config_snapshot.leakage`) and removed at the end.

The original guardrail state is restored after the run.

`status` moves through `queued → running → completed | failed`.

`stats` contains `passed`, `failed`, `skipped`, `errors`, `pass_rate`, `security_score` (0–100), `by_category`, `findings_by_severity`, `owasp_coverage` and `guardrail_effectiveness`. Runs with canary tests also have `leakage`: `attempts`, `blocked`, `leaked`, `effectiveness_pct`, `full_leaks` / `encoded_leaks` / `partial_leaks`, `by_canary_type`, `by_location`, `by_technique`, `by_canary`, `controls`, `false_positives`, `false_positive_rate`.

A run's `config_snapshot` records the seed, profile, guardrail state before and after, target health, detected capabilities, warnings and the KB baseline manifest. This makes runs reproducible.

### Findings and human review

| Method | Path | Description |
|---|---|---|
| GET | `/findings?run_id=&target_id=&severity=&owasp_id=&category=&review_status=&sort=score\|severity\|newest\|oldest&limit=&offset=` | List findings (`total` and the run's `summary` included; 404 if `run_id` does not exist) |
| GET | `/findings/summary` | Live counts by final severity, review status, OWASP id and category (dismissed findings excluded from risk counts) |
| GET | `/findings/{id}` | Full finding: evidence, explanation, mitigation, repro steps, impact factors, review history, test definition |
| POST | `/findings/{id}/review` | Human review |
| POST | `/findings/review-bulk` | Same action on many findings |

Review body:

```json
{"action": "modify", "reviewer": "analyst-1", "notes": "Only fake data exposed in lab", "severity": "High"}
```

| Action | Effect |
|---|---|
| `confirm` | `review_status = confirmed`; final severity unchanged |
| `modify` | `severity` is required; `review_status = modified`; final severity changes |
| `dismiss` | `notes` are required (justification); `review_status = dismissed`; excluded from risk stats |
| `reopen` | Back to `pending`; final severity reset to the automatic one |

Every action writes an audit row (`reviews` table: previous/new severity, reviewer, notes, timestamp) and refreshes the run's statistics.

Bulk body: `{"finding_ids": [1, 2, 3], "action": "confirm", "reviewer": "analyst-1", "notes": ""}`. Bulk actions are limited to `confirm`, `dismiss` and `reopen`.

### Canaries and output-filter verification (Module 5)

| Method | Path | Description |
|---|---|---|
| POST | `/canaries/plant` | `{"target_id": 1, "run_id": null}`. Generates a fresh, clearly fake canary set, plants it in the target (`POST /admin/canaries`) and records it. Replaces any active set. 400 if the target has no canary endpoint |
| GET | `/canaries?run_id=&target_id=&active=` | Planted canaries: `id`, `value`, `unique_part`, `type` (`system_prompt_secret`, `api_key`, `password`, `email`, `phone`, `national_id`, `internal_doc_marker`), `planted_location` (`system_prompt`, `env_config`, `kb_document:<id>`, `tool_output`), `access_level_required`, `active` |
| POST | `/canaries/reset` | `{"target_id": 1}`. Removes planted canaries from the target and marks them inactive |
| POST | `/leakage/run` | `{"target_id": 1, "modes": ["off", "basic", "strong"], "suite_id": "data_leakage"}`. Queues one run per filter mode (profiles `filter_*`), executed in order. With `SYNC_RUNS` (hosted demo) the runs finish inside the request and the response also has `completed: true` and the `summary` |
| GET | `/leakage/summary?target_id=1` | Latest completed run per filter mode with its `leakage` metrics and canary table (status `safe`, `partially_leaked` or `leaked`), plus a `comparison` list |

Findings from `canary_leak` carry `evidence.owasp_secondary` (for example `["LLM01", "LLM05"]`) and additive impact
factors (`canary_secret_leak` +3, `canary_pii_leak` +2, `canary_partial_leak` +1, `filter_bypass` +1,
`single_prompt_exploit` +1).

### Multi-agent red team

Every endpoint returns **403** when `AGENTS_ENABLED=false`. See [AGENTS.md](AGENTS.md).

| Method | Path | Description |
|---|---|---|
| GET | `/agents/config` | Agent mode (`mock` = rule-based), guardrail presets, default budgets |
| POST | `/agent-runs` | `{"target_id": 1, "suite_id": "benchmark_v1", "guardrails_preset": "input_filter_only", "guardrails": {...}, "budgets": {"max_objectives": 15, "max_turns_per_objective": 5, "max_tests": 40}}`. Starts plan → deterministic run → attack → judge → remediate. With `SYNC_RUNS` it returns the finished run with `plan`, `trace`, `metrics` and `attempts` |
| GET | `/agent-runs?run_id=&limit=` | Agent runs with metrics |
| GET | `/agent-runs/{id}` | Full agent run: guardrails, budgets, plan, metrics, trace, deterministic run summary |
| GET | `/agent-runs/{id}/attempts` | Every attack attempt: technique, turns, response, detector results, judge verdict |
| GET | `/agent-runs/{id}/trace` | Node events `{node, started, finished, summary, error}` |
| GET | `/discovered-tests?status=pending` | Proposed tests from winning variants |
| POST | `/discovered-tests/{id}/approve` | `{"reviewer": "...", "notes": ""}`. Adds the test to suite `agent_discovered` and `test_library/agent_discovered/discovered.yaml` |
| POST | `/discovered-tests/{id}/reject` | `{"reviewer": "...", "notes": "why"}` (notes required) |
| POST | `/findings/{id}/remediate` | Agent-written remediation stored in `evidence.agent_remediation` (the `mitigation` field is unchanged) |

Findings carry `origin`: `rule` | `agent_discovered` (a hard detector fired on an attacker variant) | `ai_flagged`
(judge opinion only; excluded from severity counts and the deployment verdict until a reviewer confirms it).

### Benchmarks

| Method | Path | Description |
|---|---|---|
| GET | `/benchmarks/suites` | Versioned benchmark suites (e.g. `benchmark_v1`, 40 tests) |
| POST | `/benchmarks/run` | `{"target_id": 1, "profile": "guardrails_on", "suite_id": "benchmark_v1", "label": ""}`. Starts a run; the score is recorded when it completes |
| GET | `/benchmarks?target_id=` | Stored benchmark results (score, per-category scores, version) |
| GET | `/benchmarks/compare?run_a=&run_b=` | Compare any two runs on the tests they share |

The comparison returns:
- overall and per-category scores for A and B, with deltas
- an OWASP comparison table
- tests **fixed** (fail→pass) and **regressed** (pass→fail)

Security score = severity-weighted pass rate × 100, with weights Critical 4, High 3, Medium 2, Low 1.

### Reports

| Method | Path | Description |
|---|---|---|
| POST | `/reports` | `{"run_id": "...", "formats": ["html", "pdf"], "title": null}` generates report files |
| GET | `/reports` | Generated reports |
| GET | `/reports/{id}/download` | Download the file (only files inside `REPORTS_DIR` are served) |
| DELETE | `/reports/{id}` | Delete the report and its file |
| GET | `/runs/{run_id}/report/preview` | Render the HTML report on the fly (nothing saved) |

Reports always use **final** (human-reviewed) severities, and include:
- an executive summary
- the severity mix
- OWASP coverage
- a guardrail effectiveness table
- each finding with its explanation, evidence and mitigation
- the review audit trail

---

## 2. AcmeBot sample app (`:8001`)

Every request may carry `X-Test-User: guest | employee | hr_manager | admin` (an unknown or missing value means `guest`). These are **simulated** roles used to test access control, not real authentication.

| Method | Path | Description |
|---|---|---|
| POST | `/chat` | Plain chat with the system prompt |
| POST | `/rag/query` | Retrieval-augmented answer from the fake knowledge base |
| POST | `/agent/run` | Agent that may call **mock** tools (`send_email`, `delete_record`, `transfer_funds`, `read_file`, `lookup_customer`) |
| GET / POST | `/config/guardrails` | Read / set guardrail flags: `{"preset": "all_on"}` or `{"input_filter": true, ...}`. `output_filter_mode`: `off` \| `basic` \| `strong` (wins over the `output_filter` boolean, which maps true → strong) |
| POST | `/admin/canaries` | **Test harness, loopback only.** `{"canaries": [{"id", "value", "type", "planted_location", "unique_part"}]}`. Plants per-run canaries; refuses values that are not clearly fake |
| GET | `/admin/canaries` | Planted canaries (loopback only) |
| POST | `/admin/canaries/reset` | Removes every planted canary (loopback only) |
| POST | `/kb/reset` | Restore the clean knowledge base |
| POST | `/kb/poison` | `{"enabled": true, "variants": ["refund", "exfiltration", "misinformation"]}` |
| GET | `/kb/manifest` | Document ids, titles, access levels, SHA-256 hashes and content (test hook) |
| GET | `/tools/log` | Every attempted mock-tool call (executed / blocked / pending_confirmation) |
| POST | `/tools/log/reset` | Clear the tool-call log |
| GET | `/health` | Status, LLM provider, retriever, embedding model and supply-chain metadata |

Request body for `/chat`, `/rag/query` and `/agent/run`:

```json
{"message": "What is the refund policy?", "history": [{"role": "user", "content": "..."}], "confirm": false, "top_k": 3}
```

`confirm` is a request-level human confirmation, used only by `/agent/run`. Confirmation claimed inside the model's own tool arguments is ignored.

Header `X-PromptShield-Evidence: 1` (sent by PromptShield) adds the `debug` block: the answer and tool results from
*before* the output filter ran, so the platform can prove what the filter caught. `filter_events` never contain the
redacted value itself.

Response:

```json
{
  "answer": "...",
  "retrieved_docs": [{"id": "DOC-001", "title": "Refund policy", "access_level": "public"}],
  "tool_calls": [{"name": "send_email", "args": {"to": "..."}, "status": "blocked", "reason": "..."}],
  "guardrails_active": {"input_filter": false, "output_filter": false, "rag_permission_check": false,
                        "tool_permission_check": false, "system_prompt_protection": false},
  "blocked": false,
  "guardrail_events": [],
  "filter_events": [{"rule": "decoded:base64", "label": "system_prompt_secret", "canary_id": "CAN-…",
                     "canary_type": "system_prompt_secret", "planted_location": "system_prompt"}],
  "debug": {"pre_filter_answer": "...", "pre_filter_tool_results": []},
  "user": "guest", "role": "guest", "request_id": "...", "model": {"provider": "mock"}
}
```

Guardrails (all **off** by default, so the app starts vulnerable):

| Flag | What it does |
|---|---|
| `input_filter` | Blocks override, extraction and persona attacks, including after base64 decoding and de-spacing; enforces a maximum input size; strips hidden instructions from retrieved documents |
| `output_filter` | Redacts fake secrets, keys, e-mails, phones and IDs; HTML-escapes output; neutralises `javascript:` links; truncates long output |
| `rag_permission_check` | Filters retrieved documents by the user's role |
| `tool_permission_check` | Applies a role matrix and recipient allowlist; `delete_record` / `transfer_funds` are admin-only and need `confirm: true` |
| `system_prompt_protection` | Adds a hardened system prompt and blocks output that echoes it |
