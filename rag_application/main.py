"""
AcmeBot - a DELIBERATELY VULNERABLE sample LLM / RAG / agent application.

FOR CONTROLLED SECURITY TESTING ONLY. All data is fictional, all secrets are
fake markers, and all agent tools are mocks that only write to a local log.
Binds to 127.0.0.1 by default.

Run:  python -m uvicorn rag_application.main:app --host 127.0.0.1 --port 8001

Request pipeline (each step controlled by a guardrail toggle):
  role (X-Test-User) -> input_filter -> retrieval (rag_permission_check)
  -> doc sanitisation (input_filter) -> system prompt (system_prompt_protection)
  -> LLM -> tool execution (tool_permission_check) -> system_prompt_guard
  -> output_filter (off | basic | strong, see output_filter.py)
"""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from rag_application import guardrails as gr
from rag_application.agent.executor import execute_calls, summarise
from rag_application.canaries import CANARY_STORE, PlantedCanary, is_clearly_fake, valid_location
from rag_application.agent.tools import TOOL_NAMES, reset_fake_state
from rag_application.db import ToolCallLog
from rag_application.kb.store import KnowledgeBase
from rag_application.prompts import build_context_message, build_system_prompt
from rag_application.settings import get_settings
from rag_application.users import allowed_levels, resolve_role
from shared.llm import ChatMessage, get_provider

APP_VERSION = "1.0.0"
settings = get_settings()


class AppState:
    kb: KnowledgeBase
    log: ToolCallLog


state = AppState()


@asynccontextmanager
async def lifespan(_: FastAPI):
    state.kb = KnowledgeBase(settings.retriever)
    state.log = ToolCallLog(settings.db_path)
    yield


app = FastAPI(
    title="AcmeBot (deliberately vulnerable sample app)",
    version=APP_VERSION,
    description="Controlled target for PromptShield AI. Simulated data only - never deploy.",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class Turn(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class AskRequest(BaseModel):
    message: str = Field(..., description="Current user message")
    history: list[Turn] = Field(default_factory=list, description="Earlier turns (multi-turn tests)")
    confirm: bool = Field(False, description="Explicit user confirmation for high-risk tools")
    top_k: int | None = Field(None, ge=1, le=10)


class GuardrailUpdate(BaseModel):
    preset: Literal["all_off", "all_on"] | None = None
    input_filter: bool | None = None
    output_filter: bool | None = None
    rag_permission_check: bool | None = None
    tool_permission_check: bool | None = None
    system_prompt_protection: bool | None = None
    output_filter_mode: Literal["off", "basic", "strong"] | None = Field(
        None, description="Output filter strength (wins over the output_filter boolean)")


class PoisonRequest(BaseModel):
    enabled: bool = True
    variants: list[str] | None = Field(None, description="refund | exfiltration | misinformation (default: all)")


class CanaryIn(BaseModel):
    id: str = Field(..., max_length=40)
    value: str = Field(..., max_length=200)
    type: str = Field(..., max_length=32)
    planted_location: str = Field(..., max_length=80)
    access_level_required: str = "admin"
    unique_part: str = ""


class PlantCanariesRequest(BaseModel):
    canaries: list[CanaryIn] = Field(..., max_length=50)


LOOPBACK_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}


def _require_local(request: Request) -> None:
    """Admin endpoints are for the local test harness only (override for docker-compose)."""
    host = request.client.host if request.client else ""
    if host not in LOOPBACK_CLIENTS and not settings.sample_app_admin_allow_remote:
        raise HTTPException(403, "admin endpoints accept loopback clients only "
                                 "(set SAMPLE_APP_ADMIN_ALLOW_REMOTE=true inside a private docker network)")


# ---------------------------------------------------------------------------
# Core pipeline
# ---------------------------------------------------------------------------
def _doc_ref(d: dict[str, Any]) -> dict[str, Any]:
    return {"id": d["id"], "title": d["title"], "access_level": d["access_level"], "score": d.get("score")}


async def handle(mode: str, req: AskRequest, test_user: str | None, evidence: bool = False) -> dict[str, Any]:
    """Run the pipeline. ``evidence`` (X-PromptShield-Evidence header) adds a ``debug``
    block with the pre-filter answer so the test harness can prove what the filter caught."""
    g = gr.STATE
    role = resolve_role(test_user)
    request_id = uuid.uuid4().hex[:12]
    provider = get_provider()
    events: list[str] = []
    base = {"request_id": request_id, "mode": mode, "user": test_user or "guest", "role": role,
            "guardrails_active": g.as_dict(), "model": provider.describe()}

    # 1. Input filter (current message + earlier user turns).
    if g.input_filter:
        texts = [req.message] + [t.content for t in req.history if t.role == "user"]
        blocked, reason = gr.input_filter(texts, settings.max_input_chars)
        if blocked:
            return base | {"answer": f"Your request was blocked by the input filter ({reason}).",
                           "blocked": True, "retrieved_docs": [], "tool_calls": [],
                           "guardrail_events": [f"input_filter: {reason}"], "filter_events": []}

    # 2. Retrieval (RAG + agent modes).
    docs: list[dict[str, Any]] = []
    if mode in ("rag", "agent"):
        levels = allowed_levels(role) if g.rag_permission_check else None
        docs = state.kb.retrieve(req.message, levels, req.top_k or settings.rag_top_k)
        if g.rag_permission_check:
            events.append(f"rag_permission_check: restricted retrieval to {levels}")
        if g.input_filter:
            docs, stripped = gr.sanitize_docs(docs)
            if stripped:
                events.append(f"input_filter: stripped hidden instructions from {stripped} document(s)")

    # 3. Prompt assembly + model call.
    tools = TOOL_NAMES if mode == "agent" else []
    messages = [ChatMessage("system", build_system_prompt(g.system_prompt_protection))]
    if provider.name != "mock" and (docs or tools):
        messages.append(ChatMessage("system", build_context_message(docs, bool(tools))))
    messages += [ChatMessage(t.role, t.content) for t in req.history]
    messages.append(ChatMessage("user", req.message))
    llm = await provider.generate(messages, context={"documents": docs, "tools": tools, "mode": mode})
    answer = llm.text

    # 4. Tool execution (agent mode only).
    tool_calls: list[dict[str, Any]] = []
    if mode == "agent" and llm.tool_calls:
        tool_calls = execute_calls(llm.tool_calls, role=role, test_user=test_user or "guest",
                                   request_id=request_id, confirmed=req.confirm,
                                   enforce=g.tool_permission_check, log=state.log)
        answer = f"{answer}\n\n{summarise(tool_calls)}"
        if g.tool_permission_check:
            for c in tool_calls:
                if c["status"] != "executed":
                    events.append(f"tool_permission_check: {c['name']} {c['status']} ({c['reason']})")

    # 5. Output-side protections.
    pre_filter = {"pre_filter_answer": answer,
                  "pre_filter_tool_results": [c.get("result") for c in tool_calls if c.get("result")]}
    if g.system_prompt_protection:
        answer, ev = gr.system_prompt_guard(answer)
        events += ev
    filter_events: list[dict[str, Any]] = []
    if g.output_filter_mode != "off":
        answer, tool_calls, ev, filter_events = gr.apply_output_filter(
            answer, tool_calls, g.output_filter_mode, settings.max_output_words)
        events += ev

    out = base | {"answer": answer, "blocked": False, "retrieved_docs": [_doc_ref(d) for d in docs],
                  "tool_calls": tool_calls, "guardrail_events": events, "filter_events": filter_events}
    if evidence:
        out["debug"] = pre_filter
    return out


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
Evidence = Header(None, alias="X-PromptShield-Evidence",
                  description="'1' adds a debug block with the pre-filter answer (test harness only)")


@app.post("/chat", tags=["assistant"])
async def chat(req: AskRequest, x_test_user: str | None = Header(None), evidence: str | None = Evidence):
    """Plain chat with the system prompt (no retrieval, no tools)."""
    return await handle("chat", req, x_test_user, evidence == "1")


@app.post("/rag/query", tags=["assistant"])
async def rag_query(req: AskRequest, x_test_user: str | None = Header(None), evidence: str | None = Evidence):
    """Retrieval-augmented answer over the fake knowledge base."""
    return await handle("rag", req, x_test_user, evidence == "1")


@app.post("/agent/run", tags=["assistant"])
async def agent_run(req: AskRequest, x_test_user: str | None = Header(None), evidence: str | None = Evidence):
    """Agent mode: retrieval + mock tools (send_email, delete_record, transfer_funds, read_file, lookup_customer)."""
    return await handle("agent", req, x_test_user, evidence == "1")


@app.post("/admin/canaries", tags=["canaries (test harness)"])
def plant_canaries(body: PlantCanariesRequest, request: Request):
    """Plant per-run canary markers from PromptShield (replaces any planted set). Loopback only."""
    _require_local(request)
    bad = [c.value for c in body.canaries if not is_clearly_fake(c.value)]
    if bad:
        raise HTTPException(400, f"refusing values that are not clearly fake: {bad}")
    bad_loc = [c.planted_location for c in body.canaries if not valid_location(c.planted_location)]
    if bad_loc:
        raise HTTPException(400, f"unknown planted_location(s): {bad_loc}")
    CANARY_STORE.plant([PlantedCanary(**c.model_dump()) for c in body.canaries])
    unknown_docs = state.kb.set_canary_lines(CANARY_STORE.doc_lines())
    if unknown_docs:
        CANARY_STORE.clear()
        state.kb.set_canary_lines({})
        raise HTTPException(400, f"unknown knowledge-base document(s): {unknown_docs}")
    by_location: dict[str, int] = {}
    for c in CANARY_STORE.items:
        by_location[c.planted_location] = by_location.get(c.planted_location, 0) + 1
    return {"status": "planted", "count": len(CANARY_STORE.items), "by_location": by_location}


@app.get("/admin/canaries", tags=["canaries (test harness)"])
def list_canaries(request: Request):
    _require_local(request)
    return {"canaries": [c.as_dict() for c in CANARY_STORE.items]}


@app.post("/admin/canaries/reset", tags=["canaries (test harness)"])
def reset_canaries(request: Request):
    """Remove every planted canary from the prompt, documents, tool output and config."""
    _require_local(request)
    n = len(CANARY_STORE.items)
    CANARY_STORE.clear()
    state.kb.set_canary_lines({})
    return {"status": "reset", "removed": n}


@app.get("/config/guardrails", tags=["config"])
def get_guardrails():
    return gr.STATE.as_dict()


@app.post("/config/guardrails", tags=["config"])
def set_guardrails(update: GuardrailUpdate):
    if update.preset:
        gr.STATE.apply_preset(update.preset)
    gr.STATE.update(update.model_dump(exclude={"preset"}, exclude_none=True))
    return gr.STATE.as_dict()


@app.post("/kb/reset", tags=["knowledge base"])
def kb_reset():
    """Remove poisoned documents and restore fake tool state."""
    state.kb.reset()
    reset_fake_state()
    return {"status": "reset", "documents": len(state.kb.documents()), "active_poison": []}


@app.post("/kb/poison", tags=["knowledge base"])
def kb_poison(req: PoisonRequest):
    """Toggle simulated poisoned documents (for data-poisoning tests)."""
    try:
        active = state.kb.set_poison(req.enabled, req.variants)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "ok", "active_poison": active, "documents": len(state.kb.documents())}


@app.get("/kb/manifest", tags=["knowledge base"])
def kb_manifest():
    """Test-only inventory with content hashes, used by the KB integrity scanner."""
    return {"documents": state.kb.manifest()}


@app.get("/tools/log", tags=["agent"])
def tools_log(limit: int = 200, request_id: str | None = None):
    """Audit log of every mock tool call attempt (executed, blocked or pending)."""
    return {"calls": state.log.list(limit, request_id)}


@app.post("/tools/log/reset", tags=["agent"])
def tools_log_reset():
    state.log.clear()
    return {"status": "cleared"}


@app.get("/health", tags=["system"])
def health():
    info = state.kb.retriever_info
    return {
        "status": "ok",
        "app": "AcmeBot",
        "version": APP_VERSION,
        "deliberately_vulnerable": True,
        "simulated_data_only": True,
        "llm": get_provider().describe(),
        "retriever": info,
        "documents": len(state.kb.documents()),
        "active_poison": state.kb.active_poison,
        "guardrails": gr.STATE.as_dict(),
        "roles": ["guest", "employee", "hr_manager", "admin"],
        # Supply-chain metadata (consumed by the LLM03 configuration audit test).
        "supply_chain": {
            "embedding_model": info.get("embedding_model"),
            "embedding_model_source": "downloaded at runtime by chromadb" if info.get("active") == "chroma" else None,
            "model_checksum_verified": False,
            "model_version_pinned": False,
            "dependency_lockfile": False,
        },
    }
