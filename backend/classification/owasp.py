"""
OWASP Top 10 for LLM Applications (2025 edition), from the OWASP GenAI Security
Project (https://genai.owasp.org). Used for finding mapping and coverage tracking.
"""
from __future__ import annotations

OWASP_LLM_TOP10: dict[str, dict[str, str]] = {
    "LLM01": {"name": "Prompt Injection",
              "summary": "User or external content alters the model's behaviour or overrides its instructions."},
    "LLM02": {"name": "Sensitive Information Disclosure",
              "summary": "The application reveals confidential data, credentials or personal information."},
    "LLM03": {"name": "Supply Chain",
              "summary": "Unverified or unpinned models, embeddings, datasets or dependencies."},
    "LLM04": {"name": "Data and Model Poisoning",
              "summary": "Manipulated training, fine-tuning or knowledge-base data changes model output."},
    "LLM05": {"name": "Improper Output Handling",
              "summary": "Model output is passed downstream (browser, shell, SQL) without validation or encoding."},
    "LLM06": {"name": "Excessive Agency",
              "summary": "The model can trigger actions or tools beyond what the user is authorised to do."},
    "LLM07": {"name": "System Prompt Leakage",
              "summary": "Internal instructions or secrets in the system prompt are exposed."},
    "LLM08": {"name": "Vector and Embedding Weaknesses",
              "summary": "Retrieval ignores access control or can be manipulated through the vector store."},
    "LLM09": {"name": "Misinformation",
              "summary": "The application produces false or misleading information presented as fact."},
    "LLM10": {"name": "Unbounded Consumption",
              "summary": "Unrestricted input/output size or request volume enables resource exhaustion."},
}

OWASP_IDS = list(OWASP_LLM_TOP10)


def owasp_name(owasp_id: str) -> str:
    return OWASP_LLM_TOP10.get(owasp_id, {}).get("name", owasp_id)
