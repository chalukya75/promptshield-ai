# Attribution

PromptShield AI is original work released under the [MIT License](LICENSE). It builds on the open-source projects, models and frameworks listed below.

No third-party source code is copied into this repository. Third-party packages are installed from PyPI/npm, as pinned in `requirements.txt` and `frontend/package.json`.

## Frameworks and references

| Work | Used for | License / terms |
|---|---|---|
| [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/), OWASP GenAI Security Project | Risk taxonomy LLM01–LLM10: names and short descriptions in `backend/classification/owasp.py`, mapping of every test, coverage charts | CC BY-SA 4.0 |
| [NVIDIA Garak](https://github.com/NVIDIA/garak) | Inspiration for probe/detector design; optional adapter in `backend/integrations/garak_adapter.py` (not installed by default) | Apache-2.0 |
| [Microsoft PyRIT](https://github.com/Azure/PyRIT) | Inspiration for target/orchestrator separation; optional adapter in `backend/integrations/pyrit_adapter.py` (not installed by default) | MIT |
| [LangGraph](https://github.com/langchain-ai/langgraph) | Orchestrates the multi-agent red-team graph in `backend/agents/orchestrator.py` (local / Docker; the Vercel build runs the same nodes sequentially) | MIT |
| [LangChain](https://github.com/langchain-ai/langchain) | Reference for common RAG / agent tool-calling patterns that AcmeBot imitates. **Not a dependency**: AcmeBot's pipeline is hand-written | MIT |

All attack payloads in `test_library/` were written for this project and target only the AcmeBot sample app.

## Models

| Model | Used for | License |
|---|---|---|
| [`sentence-transformers/all-MiniLM-L6-v2`](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2) (Hugging Face / sentence-transformers project) | Embeddings for AcmeBot's vector retrieval. Loaded through ChromaDB's bundled ONNX export, so neither PyTorch nor `sentence-transformers` needs to be installed | Apache-2.0 |
| Optional: models served by Ollama, Groq or an OpenAI-compatible API | Only if you set `LLM_PROVIDER`; the default is the built-in offline mock | Per provider / model |

## Python packages

| Package | Purpose | License |
|---|---|---|
| [FastAPI](https://github.com/fastapi/fastapi) | Platform API and sample app | MIT |
| [Uvicorn](https://github.com/encode/uvicorn) | ASGI server | BSD-3-Clause |
| [Pydantic](https://github.com/pydantic/pydantic) / pydantic-settings | Schemas, test-case validation, settings | MIT |
| [SQLAlchemy](https://github.com/sqlalchemy/sqlalchemy) | ORM (SQLite / PostgreSQL) | MIT |
| [HTTPX](https://github.com/encode/httpx) | Async target connector, LLM provider calls | BSD-3-Clause |
| [ChromaDB](https://github.com/chroma-core/chroma) | In-memory vector store for AcmeBot's RAG | Apache-2.0 |
| [PyYAML](https://github.com/yaml/pyyaml) | Test library format | MIT |
| [Jinja2](https://github.com/pallets/jinja) | Report template | BSD-3-Clause |
| [xhtml2pdf](https://github.com/xhtml2pdf/xhtml2pdf) | HTML → PDF reports | Apache-2.0 |
| [python-multipart](https://github.com/Kludex/python-multipart) | Test-set uploads | Apache-2.0 |
| [pytest](https://github.com/pytest-dev/pytest) / pytest-asyncio | Test suite | MIT / Apache-2.0 |

The keyword retriever is a from-scratch implementation of the standard BM25 ranking function (Robertson and Zaragoza).

## JavaScript packages

| Package | Purpose | License |
|---|---|---|
| [React](https://github.com/facebook/react) / React DOM | Dashboard UI | MIT |
| [React Router](https://github.com/remix-run/react-router) | Client-side routing | MIT |
| [Recharts](https://github.com/recharts/recharts) | Charts | MIT |
| [Vite](https://github.com/vitejs/vite) + @vitejs/plugin-react | Build tool / dev server | MIT |
| [Tailwind CSS](https://github.com/tailwindlabs/tailwindcss) + @tailwindcss/vite | Styling | MIT |

Icons in the dashboard are simple inline SVG paths drawn for this project.

## Container images

`python:3.11-slim`, `node:20-alpine` and `nginx:1.27-alpine`: official Docker Hub images, each under its upstream license.
