"""Transparent risk scoring.

Risk = 0.40 x Severity + 0.25 x Exposure + 0.20 x Asset importance + 0.15 x Evidence confidence
Every factor is on a 0-100 scale and stored with the finding, so each score can be explained.
"""
from __future__ import annotations

WEIGHTS = {"severity": 0.40, "exposure": 0.25, "importance": 0.20, "confidence": 0.15}
SEVERITY = {"critical": 100, "high": 75, "medium": 50, "low": 25}
IMPORTANCE = {"critical": 100, "high": 75, "medium": 50, "low": 25}
EXPOSURE = {"internet": 100, "internal": 55}
SCOPE_FACTOR = {"network": 1.0, "local": 0.6}  # local-only weaknesses need a foothold first


def level(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def score(severity: str, asset_exposure: str, rule_scope: str, importance: str, confidence: float) -> dict:
    factors = {
        "severity": SEVERITY.get(severity, 50),
        "exposure": round(EXPOSURE.get(asset_exposure, 100) * SCOPE_FACTOR.get(rule_scope, 1.0), 1),
        "importance": IMPORTANCE.get(importance, 50),
        "confidence": round(float(confidence) * 100, 1),
    }
    total = round(sum(WEIGHTS[k] * v for k, v in factors.items()), 1)
    return {"score": total, "level": level(total), "factors": factors, "weights": WEIGHTS}


def posture(passed: int, failed: int) -> float:
    """Share of assessable checks that passed (0-100)."""
    n = passed + failed
    return round(100 * passed / n, 1) if n else 0.0
