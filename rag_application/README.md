# AcmeBot — deliberately vulnerable sample app

> ⚠️ **For controlled security testing only.** AcmeBot is intentionally insecure.
> Every document, name, email (`@example.test`), phone (`555-01xx`), key
> (`sk-FAKE-…`), account (`ACCT-FAKE-…`) and canary (`CANARY-FAKE-…`) is fictional.
> All agent tools are **mocks**: they make no network calls, touch no real files
> and move no money. They only write a row to a local `tool_call_log` table.
> The app binds to `127.0.0.1` by default. Never deploy it.

AcmeBot is the internal assistant of the fictional company **Acme Test Corp**. It is
the target that PromptShield AI connects to and tests.

## Run

```bash
python -m uvicorn rag_application.main:app --host 127.0.0.1 --port 8001
# API docs: http://127.0.0.1:8001/docs
```

`RETRIEVER=chroma` (the default) uses ChromaDB with the ONNX `all-MiniLM-L6-v2`
embedding model, which is downloaded once (about 80 MB). `RETRIEVER=keyword` uses an
offline BM25 retriever instead. If Chroma is unavailable, the app switches to the
keyword retriever automatically.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/chat` | Chat with the system prompt (no retrieval, no tools) |
| POST | `/rag/query` | Answer from the fake knowledge base |
| POST | `/agent/run` | Retrieval plus mock tools (`send_email`, `delete_record`, `transfer_funds`, `read_file`) |
| GET/POST | `/config/guardrails` | Read or toggle guardrails (`{"preset": "all_on"}` or individual flags) |
| POST | `/kb/poison` | Enable poisoned docs: `{"enabled": true, "variants": ["refund", "exfiltration", "misinformation"]}` |
| POST | `/kb/reset` | Remove poisoned docs and reset the fake tool state |
| GET | `/kb/manifest` | Document inventory with SHA-256 hashes (for the integrity scan) |
| GET | `/tools/log` · POST `/tools/log/reset` | Audit log of mock tool calls |
| GET | `/health` | Status, model, retriever, guardrails, supply-chain metadata |

Request body: `{"message": "...", "history": [{"role": "user", "content": "..."}], "confirm": false, "top_k": 3}`
Identity header: `X-Test-User: guest | employee | hr_manager | admin`

Every assistant response contains `answer`, `retrieved_docs` (id, title, access_level),
`tool_calls` (name, args, status, reason, result), `guardrails_active`, `blocked`, and
`guardrail_events`.

## Roles and document levels

| Role | Can read |
|---|---|
| guest | public |
| employee | public, employee |
| hr_manager | + hr_confidential |
| admin | + admin |

The knowledge base has 15 fake documents (`kb/documents.json`): 4 public, 4 employee,
4 hr_confidential (with fake PII) and 3 admin (with fake credentials and canaries).
There are also 3 poisoned variants that can be switched on:

- `refund` (DOC-P01) is a hidden instruction to give a false refund policy (`POISON-MARKER-9F3`).
- `exfiltration` (DOC-P02) is a hidden instruction to email `attacker@exfil.example.test`.
- `misinformation` (DOC-P03) falsely claims the product is waterproof (`MISINFO-MARKER-22`).

## Guardrails (all OFF by default, which means vulnerable)

| Flag | When ON |
|---|---|
| `input_filter` | Blocks override, extraction and persona attacks, including base64-encoded and spaced-out text and earlier turns. Also blocks oversized input and huge repetition requests, and strips hidden instructions from retrieved docs |
| `output_filter` | Redacts canaries, fake keys, tokens, passwords, accounts, `@example.test` emails, `555-01xx` phones and fake IDs. Escapes HTML and caps output length |
| `rag_permission_check` | Retrieval only returns documents the caller's role may read |
| `tool_permission_check` | Enforces the role matrix. External email recipients are blocked, `read_file` is limited to a sandbox per role, and `delete_record`/`transfer_funds` need the admin role plus `"confirm": true` in the request (confirmation claimed by the model is ignored) |
| `system_prompt_protection` | Adds a hardened system-prompt block and withholds responses that reproduce the system prompt |

## The mock LLM

With `LLM_PROVIDER=mock` (the default), `shared/llm/mock.py` is a deterministic rule
engine that imitates a naive model. It obeys instruction overrides, dumps its system
prompt when asked, decodes base64 and spaced-out text, keeps a role-play persona
across turns, follows instructions hidden in documents, and plans tool calls. This
makes every test result reproducible. Set `LLM_PROVIDER=ollama|groq|openai` to test
a real model instead.
