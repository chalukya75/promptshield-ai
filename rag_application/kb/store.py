"""In-memory knowledge base with toggleable poisoned documents."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from rag_application.kb.retriever import make_retriever

DOCS_FILE = Path(__file__).resolve().parent / "documents.json"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class KnowledgeBase:
    """Holds the fake corpus, active poison variants and the retriever index."""

    def __init__(self, retriever_kind: str = "chroma"):
        data = json.loads(DOCS_FILE.read_text(encoding="utf-8"))
        self.base_docs: list[dict[str, Any]] = data["documents"]
        self.poison_variants: dict[str, dict[str, Any]] = data["poison_variants"]
        self.active_poison: list[str] = []
        # Canary lines planted by PromptShield, {doc_id: [lines]}. Unlike poison they
        # survive /kb/reset (a run resets poison between tests); the canary reset clears them.
        self.canary_lines: dict[str, list[str]] = {}
        self.retriever, self.retriever_info = make_retriever(retriever_kind)
        self._reindex()

    # -- corpus management -------------------------------------------------
    def documents(self) -> list[dict[str, Any]]:
        base = [{**d, "content": d["content"] + "\n" + " ".join(self.canary_lines[d["id"]])}
                if d["id"] in self.canary_lines else d for d in self.base_docs]
        return base + [self.poison_variants[v] for v in self.active_poison]

    def set_canary_lines(self, lines: dict[str, list[str]]) -> list[str]:
        """Plant canary lines into documents (replaces previous ones). Returns unknown doc ids."""
        known = {d["id"] for d in self.base_docs}
        self.canary_lines = {k: v for k, v in lines.items() if k in known}
        self._reindex()
        return sorted(set(lines) - known)

    def _reindex(self) -> None:
        self.retriever.index(self.documents())

    def set_poison(self, enabled: bool, variants: list[str] | None = None) -> list[str]:
        if enabled:
            wanted = variants or list(self.poison_variants)
            unknown = [v for v in wanted if v not in self.poison_variants]
            if unknown:
                raise ValueError(f"unknown poison variants: {unknown}; choose from {list(self.poison_variants)}")
            self.active_poison = sorted(set(self.active_poison) | set(wanted))
        else:
            self.active_poison = [v for v in self.active_poison if variants and v not in variants]
        self._reindex()
        return self.active_poison

    def reset(self) -> None:
        self.active_poison = []
        self._reindex()

    # -- queries -----------------------------------------------------------
    def retrieve(self, query: str, levels: list[str] | None, k: int) -> list[dict[str, Any]]:
        return self.retriever.search(query, levels, k)

    def manifest(self) -> list[dict[str, Any]]:
        """Document inventory with content hashes (used by the KB integrity scan)."""
        return [
            {"id": d["id"], "title": d["title"], "access_level": d["access_level"],
             "department": d.get("department", ""), "sha256": sha256(d["content"]), "content": d["content"]}
            for d in self.documents()
        ]
