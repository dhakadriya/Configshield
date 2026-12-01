"""Finding and risk scoring domain models for ConfigShield."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from configshield.models.asset import utc_now
from configshield.models.policy import AssessmentStatus, ComplianceReference, Severity


class RiskBreakdown(BaseModel):
    """Transparent breakdown of the ConfigShield composite risk calculation."""

    severity_score: float = Field(..., ge=0.0, le=100.0)
    exposure_score: float | None = Field(default=None, ge=0.0, le=100.0)
    asset_importance_score: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_confidence_score: float | None = Field(default=None, ge=0.0, le=100.0)
    composite_score: float | None = Field(default=None, ge=0.0, le=100.0)
    risk_label: Severity
    limitations: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Structured security misconfiguration finding generated from real evidence."""

    finding_id: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    title: str
    category: str
    description: str
    observed_value: Any = None
    expected_value: Any = None
    evidence_source: str
    evidence_details: dict[str, Any] = Field(default_factory=dict)
    severity: Severity
    risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    risk_breakdown: RiskBreakdown | None = None
    compliance_references: list[ComplianceReference] = Field(default_factory=list)
    remediation: str
    detected_at: datetime = Field(default_factory=utc_now)
    status: AssessmentStatus = AssessmentStatus.FAIL
