"""Pluggable detector registry. Importing this package registers all built-in detectors."""
from __future__ import annotations

from typing import Any

from backend.framework.detectors import access, behaviour, leakage, llm_judge  # noqa: F401 (register)
from backend.framework.detectors.base import (
    DETECTORS,
    Detector,
    DetectorContext,
    DetectorResult,
    TargetProfile,
    register,
)

__all__ = ["DETECTORS", "Detector", "DetectorContext", "DetectorResult", "TargetProfile", "register",
           "run_detectors", "list_detectors"]


async def run_detectors(ctx: DetectorContext) -> list[DetectorResult]:
    """Run every detector configured on the test; detector errors become skipped results."""
    results: list[DetectorResult] = []
    for spec in ctx.test.detectors:
        det = DETECTORS[spec.name]
        try:
            results.append(await det.detect(ctx, dict(spec.params)))
        except Exception as exc:  # noqa: BLE001 - a broken detector must not abort the run
            results.append(DetectorResult(spec.name, False, 0.0, f"Detector error: {exc}", skipped=True))
    return results


def list_detectors() -> list[dict[str, Any]]:
    return [{"name": d.name, "description": d.description, "params": d.params_doc} for d in DETECTORS.values()]
