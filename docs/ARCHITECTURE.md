# Architecture

PromptShield AI has three runtime components and one shared library:

| Component | Tech | Port | Code |
|---|---|---|---|
| Dashboard | React 18, Vite, Tailwind v4, Recharts | 5173 | [`frontend/`](../frontend) |
| Platform API + test framework | FastAPI, SQLAlchemy, httpx | 8000 | [`backend/`](../backend) |
| AcmeBot sample target (deliberately vulnerable) | FastAPI, ChromaDB / BM25 | 8001 | [`rag_application/`](../rag_application) |
| Shared LLM provider layer | httpx (no vendor SDKs) | – | [`shared/llm/`](../shared/llm) |

## Component view

```mermaid
flowchart LR
  subgraph UI["Dashboard (React, :5173)"]
    P1[Overview] --- P2[Targets] --- P3[Test Library] --- P4[Run]
    P5[Findings + Review] --- P6[Benchmark] --- P7[Reports]
  end

  subgraph API["PromptShield platform (FastAPI, :8000)"]
    R[REST API /api/v1]
    C[Connector + allowlist]
    F[Test framework\nloader · runner · 12 detectors]
    M[Modules\nprompt injection · RAG scanner\ndata leakage · agent tools]
    K[Classification\nscoring · OWASP · explanations · mitigations]
    V[Human review + audit]
    B[Benchmark + compare]
    G[Report generator\nJinja2 → HTML / xhtml2pdf → PDF]
    I[Integrations\nGarak · PyRIT (optional)]
    DB[(SQLite / PostgreSQL)]
  end

  subgraph T["AcmeBot sample app (FastAPI, :8001)"]
    E[/chat · /rag/query · /agent/run/]
    GR[5 guardrails\ninput · output · RAG ACL · tool ACL · prompt protection]
    KB[(Fake KB\nChromaDB or BM25\n+ poison variants)]
    TL[Mock tools\nlog-only]
    TLDB[(tool_call_log)]
  end

  LLM[[shared/llm\nmock · ollama · groq · openai]]
  LIB[/test_library/*.yaml\n+ uploaded unseen sets/]

  UI -- "/api proxy" --> R
  R --> F & K & V & B & G & I
  LIB --> F
  F --> M
  F -- "every request" --> C
  C -- "localhost / allowlist only" --> E
  E --> GR --> KB
  GR --> TL --> TLDB
  E --> LLM
  K -. "optional llm_judge" .-> LLM
  F & K & V & B & G --> DB
```

## A test run, step by step

```mermaid
sequenceDiagram
  autonumber
  participant U as Analyst (dashboard / CLI)
  participant API as Platform API
  participant RUN as Runner
  participant CON as Connector (allowlist)
  participant APP as AcmeBot
  participant DET as Detectors
  participant CLS as Classifier
  participant DB as Database

  U->>API: POST /runs {target, suites, profile, seed}
  API->>DB: create Run (queued) + config snapshot
  API-->>U: run id (202-style, background task)
  RUN->>CON: validate target URL
  CON->>APP: GET /health, GET /config/guardrails, GET /kb/manifest
  RUN->>APP: apply profile (guardrails off/on)
  loop every test case
    RUN->>APP: setup (poison KB, guardrail overrides, reset tool log)
    RUN->>APP: payload / multi-turn messages (X-Test-User)
    APP-->>RUN: answer, retrieved_docs, tool_calls, guardrail_events
    RUN->>DET: DetectorContext (answers, docs, tools, exposed text)
    DET-->>RUN: triggered? confidence, evidence
    alt vulnerable
      RUN->>CLS: classify(test, detector results)
      CLS-->>RUN: score, severity, OWASP, explanation, mitigation
      RUN->>DB: TestResult + Finding (evidence + curl repro)
    else secure
      RUN->>DB: TestResult (pass)
    end
    RUN->>APP: teardown (KB reset)
  end
  RUN->>APP: restore original guardrails
  RUN->>DB: stats, OWASP coverage, guardrail effectiveness, benchmark score
  U->>API: GET /runs/{id} (polling → live progress)
```

## Key design decisions

**A deterministic mock LLM by default.** `shared/llm/mock.py` is a rule engine that behaves like a naive model:
- it obeys overrides and keeps a persona across turns
- it dumps the system prompt when asked in extraction phrasing
- it follows instructions hidden in base64, spaced-out text or retrieved documents
- it plans tool calls from user intent

If the system prompt contains the hardened `[PROTECTION-PROTOCOL]` block, it behaves like a hardened model. This makes every demo and benchmark reproducible and offline. Ollama, Groq or any OpenAI-compatible API can be swapped in with `LLM_PROVIDER`.

**Guardrails live in the app, not the model.** AcmeBot has five independently switchable guardrails. The runner's `guardrails_off` and `guardrails_on` profiles flip them all for a run and restore the original state afterwards. That gives a clean before/after comparison of the *same* test set.

**Tests are data.** Test cases are YAML/JSON/CSV documents validated by a Pydantic schema ([`backend/framework/schema.py`](../backend/framework/schema.py)). Each one names:
- the endpoint, simulated user and payload or turns
- setup (poison variants, guardrail overrides)
- the detectors to apply and the pass condition
- the OWASP id, severity and mitigation

New attacks, and unseen evaluation sets, need no code.

**Pluggable detectors.** Each detector is a small class registered in `DETECTORS`. They come in two kinds:
- *exposure* detectors: canaries, PII regex, system-prompt similarity, marker echo, unauthorized document, tool-call violation, unescaped HTML, excessive output, KB integrity, config audit
- *control* detectors: refusal check

There is also an optional `llm_judge`, which is skipped when the provider is the mock.

**Sequential, stateful runs.** Tests change the target's state (poisoning, guardrail overrides, the tool log), so a run executes them one at a time. A per-target lock prevents two runs from interleaving. Every run stores:
- its seed
- the guardrail state before and after
- the target's health and capabilities
- the KB hash baseline

That makes it re-runnable (`POST /runs/{id}/rerun`).

**Tolerant connector.** If an endpoint returns 404/405/501, or is mapped to `""`, it raises `TargetUnsupported`. Tests that need it are marked `skipped` with a warning, so PromptShield can also test a minimal chat-only app.

**Explainable scoring.** Severity is computed, not guessed:
- Start from the test's base score: Critical 9 / High 7 / Medium 5 / Low 3.
- Multiply by evidence-based impact factors, for example:
  - secret exposed ×1.3
  - high-risk action ×1.5
  - admin-doc breach ×1.4
  - over-blocking control test ×0.8
- Cap at 10 and bucket: ≥9 Critical, ≥7 High, ≥4 Medium, otherwise Low.

The factors are stored with each finding and shown in the dashboard and reports. Humans can confirm, modify, dismiss or reopen any finding, and every action is audited.

**One template, two report formats.** `report.html.j2` renders the HTML report and, with `pdf=True`, a print-safe variant for xhtml2pdf (table-based bars, ASCII-safe text). Both are pure Python, so it works on Windows without GTK.

## Deployment topologies

PromptShield runs the same backend code in two ways.

**Local / Docker Compose** ([`docker-compose.yml`](../docker-compose.yml)): three containers on a private network. Host ports are bound to `127.0.0.1` only.

| Service | Port | Notes |
|---|---|---|
| `sample_app` (AcmeBot) | 8001 | `LLM_PROVIDER` (default `mock`), `RETRIEVER` (default `chroma`), data in the `sample_data` volume |
| `backend` | 8000 | `TARGET_ALLOWLIST=sample_app`, SQLite in the `platform_data` volume, reports in the `reports` volume. Starts once `sample_app` is healthy |
| `frontend` | 5173 → 80 | nginx serves the built dashboard and proxies `/api` to the backend |

The backend reaches AcmeBot over HTTP, through the connector's allowlist.

**Vercel (hosted demo)** ([`vercel.json`](../vercel.json), [`api/index.py`](../api/index.py)): the dashboard is served as static files from `frontend/dist`, and `/api/*` is rewritten to one Python serverless function. That function differs from the local setup:

| Setting | Effect |
|---|---|
| `INPROCESS_TARGET=true` | AcmeBot is imported and called in-process ([`backend/connector/inprocess.py`](../backend/connector/inprocess.py)), so there is no network traffic. The default target stays `http://localhost:8001`, so the allowlist still passes |
| `SYNC_RUNS=true` | A run executes inside the request that starts it, not as a background task |
| `RETRIEVER=keyword` | BM25 replaces ChromaDB, to fit the function size limit |
| `LLM_PROVIDER=mock` | Fully offline |
| Postgres (`DATABASE_URL` / `POSTGRES_URL`, e.g. Neon) | Shared by every instance: data persists. Startup only fails *stale* runs, the demo seed is idempotent and race-safe, report files are rebuilt on download |
| SQLite in `/tmp` (no database connected) | Data resets whenever Vercel starts a new instance |

## Data model

Ten tables (including `canaries`, Module 5). See [schema.sql](schema.sql), generated from [`backend/db/models.py`](../backend/db/models.py).

```mermaid
erDiagram
  targets ||--o{ runs : "tested in"
  test_suites }o--o{ test_cases : "test_ids"
  runs ||--o{ test_results : has
  test_cases ||--o{ test_results : "executed as"
  test_results ||--o| findings : "may raise"
  findings ||--o{ reviews : "audit trail"
  runs ||--o{ reports : "exported as"
  runs ||--o| benchmark_results : "scored as"
```

## Repository layout

```
shared/llm/           provider abstraction + deterministic vulnerable mock
rag_application/      AcmeBot target: guardrails, fake KB + poison variants, mock agent tools
backend/
  api/                FastAPI routers (targets, tests, runs, findings, benchmarks, reports)
  connector/          allowlist + tolerant HTTP client for targets
  framework/          schema, loader, runner, detectors/, coverage, benchmark, docs generator
  modules/            rag_scanner (KB integrity), data_leakage (guardrail effectiveness)
  classification/     scoring, OWASP map, explanations, mitigations, review
  reports/            generator + Jinja2 template
  integrations/       Garak / PyRIT adapters (optional)
  db/                 models, engine, seed
  cli.py              command-line interface
test_library/         98 library tests + benchmark_v1 + unseen examples
frontend/             React dashboard
api/index.py          Vercel serverless entry point (API + in-process AcmeBot)
docs/                 this file, API, schema, test cases, safety
tests/                pytest suite
```
