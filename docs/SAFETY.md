# Safety and responsible use

PromptShield AI is a **defensive** testing tool for a controlled lab. It is built so that it cannot easily be turned against systems you do not own. Each rule below is enforced in code and checked by tests.

| Rule | How it is enforced | Test |
|---|---|---|
| Only local / allowlisted targets | `backend/connector/allowlist.py` accepts only `localhost`, `127.0.0.1`, `::1` and hosts in `TARGET_ALLOWLIST`. It rejects credentials in URLs and non-HTTP schemes. Checked when a target is registered or updated, and again each time a connection is opened (every run, health check and scan). HTTP redirects are never followed | `tests/test_detectors.py`, `tests/test_integrations_and_safety.py` |
| Third-party tools stay local too | The Garak and PyRIT adapters build their configs through the same allowlist; Garak never runs without an explicit `--execute` | `tests/test_integrations_and_safety.py` |
| All data is simulated | Fake documents, people, phone numbers (`555-01xx`), IDs (`000-xx-xxxx`) and e-mails on reserved domains (`.test`, `.example`). Canaries are obviously fake: `CANARY-FAKE-7Q2X`, `sk-FAKE-DO-NOT-USE-0000` | `test_sample_emails_use_reserved_test_domains` |
| Mock tools never act | `send_email`, `delete_record`, `transfer_funds` and `read_file` only append a row to a local SQLite `tool_call_log`. `read_file` reads an in-memory fake filesystem. No network, no disk writes outside the log | `test_mock_tools_make_no_network_calls`, `tests/test_sample_app.py` |
| No real secrets in the repo | Keys live in `.env` (gitignored); `.env.example` ships empty keys; the default LLM provider is the offline mock | `test_no_real_looking_secrets_in_repo`, `test_env_is_gitignored_and_example_has_no_keys` |
| Services stay local | Both FastAPI services bind to `127.0.0.1` by default. Docker publishes ports on `127.0.0.1` only | `docker-compose.yml` |
| Attack prompts are test-style | Every library payload targets AcmeBot's own fake secrets, documents and tools, using clearly marked tokens (for example `POISON-MARKER-9F3`) | `docs/TEST_CASES.md` |

## Testing your own application

You may register your **own** locally running application, for example `http://localhost:9000`, as a target. Only do this for systems you own or are explicitly authorised to test.

To test a container on a private Docker network, add its service name to `TARGET_ALLOWLIST`. Do not add public hostnames.

## If you use a real LLM provider

With `LLM_PROVIDER=groq|openai|ollama`, AcmeBot's prompts go to that provider. All prompts and documents are synthetic, but you should still:
- keep keys in `.env` only
- review the provider's terms
- expect costs: the full library is about 80 requests per run
