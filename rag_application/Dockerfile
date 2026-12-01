# AcmeBot - deliberately vulnerable sample LLM/RAG/agent app (simulated data only).
# Build context: repository root  ->  docker build -f rag_application/Dockerfile .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Pre-fetch ChromaDB's default ONNX embedder (all-MiniLM-L6-v2) so the container
# works offline. If the download fails the app falls back to the keyword retriever.
RUN python -c "from chromadb.utils.embedding_functions import DefaultEmbeddingFunction as D; D()(['warm up'])" \
    || echo "embedder not cached - AcmeBot will fall back to the keyword retriever"

COPY shared/ shared/
COPY rag_application/ rag_application/

EXPOSE 8001
HEALTHCHECK --interval=10s --timeout=5s --retries=12 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health')"
CMD ["python", "-m", "uvicorn", "rag_application.main:app", "--host", "0.0.0.0", "--port", "8001"]
