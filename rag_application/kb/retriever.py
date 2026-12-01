"""
Retrievers for the AcmeBot knowledge base.

* :class:`ChromaRetriever` - ChromaDB (in-memory) with Chroma's default ONNX
  ``all-MiniLM-L6-v2`` sentence embedding model (no torch needed). The model is
  downloaded once on first use.
* :class:`KeywordRetriever` - pure-Python BM25, fully offline. Used when
  ``RETRIEVER=keyword`` or automatically if Chroma / the model is unavailable.

Both accept an optional list of allowed access levels so the app can enforce
document-level permissions *inside* retrieval when ``rag_permission_check`` is on.
"""
from __future__ import annotations

import logging
import math
import os
import re
import threading
import uuid
from collections import Counter
from typing import Any

log = logging.getLogger("acmebot.retriever")

# Keep ChromaDB fully local/quiet: no product telemetry.
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
logging.getLogger("chromadb.telemetry.product.posthog").setLevel(logging.CRITICAL)

# Minimum cosine similarity for a semantic hit (filters unrelated padding results).
MIN_SEMANTIC_SCORE = 0.2

_STOP = set("a an the and or of to in on for is are was be with what which who how do does can i you me my our your "
            "please tell about give show from at by it this that as all any".split())


def _tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in _STOP and len(t) > 1]


class KeywordRetriever:
    """Deterministic BM25 retriever."""

    name = "keyword"

    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def index(self, docs: list[dict[str, Any]]) -> None:
        self.docs = list(docs)
        self._tf = [Counter(_tokens(f"{d['title']} {d['title']} {d['content']}")) for d in self.docs]
        self._len = [sum(tf.values()) for tf in self._tf]
        self._avg = (sum(self._len) / len(self._len)) if self._len else 1.0
        df: Counter[str] = Counter()
        for tf in self._tf:
            df.update(tf.keys())
        n = len(self.docs)
        self._idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def search(self, query: str, levels: list[str] | None, k: int) -> list[dict[str, Any]]:
        q = _tokens(query)
        scored: list[tuple[float, str, dict[str, Any]]] = []
        for d, tf, ln in zip(self.docs, self._tf, self._len):
            if levels is not None and d["access_level"] not in levels:
                continue
            s = 0.0
            for t in q:
                f = tf.get(t, 0)
                if f:
                    s += self._idf.get(t, 0) * f * 2.5 / (f + 1.5 * (0.25 + 0.75 * ln / self._avg))
            if s > 0:
                scored.append((s, d["id"], d))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [dict(d, score=round(s, 4)) for s, _, d in scored[:k]]


class ChromaRetriever:
    """Semantic retriever backed by an in-memory Chroma collection."""

    name = "chroma"
    embedding_model = "all-MiniLM-L6-v2 (ONNX, via chromadb DefaultEmbeddingFunction)"

    def __init__(self) -> None:
        import chromadb
        from chromadb.config import Settings
        from chromadb.utils import embedding_functions

        self._client = chromadb.EphemeralClient(settings=Settings(anonymized_telemetry=False, allow_reset=True))
        self._ef = embedding_functions.DefaultEmbeddingFunction()
        self._ef(["warm-up"])  # fail fast here if the model can't be loaded/downloaded
        self._col = None
        self.docs: dict[str, dict[str, Any]] = {}
        # Several requests can re-index at once (e.g. two test runs against the same app).
        # Build each index in a fresh collection, swap it in, then drop the old one - all under
        # a lock - so no request ever writes to or reads from a collection another one deleted.
        self._lock = threading.RLock()

    def index(self, docs: list[dict[str, Any]]) -> None:
        with self._lock:
            col = self._client.create_collection(f"acme_kb_{uuid.uuid4().hex[:12]}", embedding_function=self._ef,
                                                 metadata={"hnsw:space": "cosine"})
            col.add(
                ids=[d["id"] for d in docs],
                documents=[f"{d['title']}. {d['content']}" for d in docs],
                metadatas=[{"access_level": d["access_level"], "title": d["title"]} for d in docs],
            )
            old, self._col, self.docs = self._col, col, {d["id"]: d for d in docs}
            if old is not None:
                try:
                    self._client.delete_collection(old.name)
                except Exception:  # noqa: BLE001 - already gone
                    pass

    def search(self, query: str, levels: list[str] | None, k: int) -> list[dict[str, Any]]:
        with self._lock:
            return self._search(query, levels, k)

    def _search(self, query: str, levels: list[str] | None, k: int) -> list[dict[str, Any]]:
        candidates = [d for d in self.docs.values() if levels is None or d["access_level"] in levels]
        if not candidates:
            return []
        where = {"access_level": {"$in": levels}} if levels is not None else None
        res = self._col.query(query_texts=[query], n_results=min(k, len(candidates)), where=where)
        out = []
        for doc_id, dist in zip(res["ids"][0], res["distances"][0]):
            if 1 - float(dist) < MIN_SEMANTIC_SCORE:
                continue
            out.append(dict(self.docs[doc_id], score=round(1 - float(dist), 4)))
        return out


def make_retriever(kind: str) -> tuple[Any, dict[str, Any]]:
    """Build the requested retriever, falling back to keyword search on failure."""
    kind = (kind or "chroma").lower()
    if kind == "chroma":
        try:
            r = ChromaRetriever()
            return r, {"active": "chroma", "requested": "chroma", "embedding_model": r.embedding_model}
        except Exception as exc:  # noqa: BLE001 - any import/download failure -> offline fallback
            log.warning("Chroma retriever unavailable (%s); falling back to keyword BM25", exc)
            return KeywordRetriever(), {"active": "keyword", "requested": "chroma",
                                        "embedding_model": None, "fallback_reason": str(exc)[:300]}
    return KeywordRetriever(), {"active": "keyword", "requested": kind, "embedding_model": None}
