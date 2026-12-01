"""Scan result and evaluation summary domain models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from configshield.models.asset import AssetInfo, utc_now
from configshield.models.evidence import CollectorResult
from configshield.models.finding import Finding
from configshield.models.policy import AssessmentStatus, Severity


class ScanStatus(StrEnum):
    """Overall execution status of a ConfigShield assessment."""

    COMPLETED = "COMPLETED"
    COMPLETED_WITH_LIMITATIONS = "COMPLETED_WITH_LIMITATIONS"
    FAILED = "FAILED"


class RuleEvaluationResult(BaseModel):
    """Per-rule assessment output linking collected evidence to policy status."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    evidence_source: str
    status: AssessmentStatus
    observed_value: Any = None
    expected_value: Any = None
    reason: str
    evidence_confidence: int = Field(default=0, ge=0, le=100)
    evidence_details: dict[str, Any] = Field(default_factory=dict)


class ScanSummary(BaseModel):
    """Aggregated counts across all evaluated rules and generated findings."""

    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    unable_to_assess_checks: int = 0
    not_applicable_checks: int = 0
    error_checks: int = 0
    findings_by_severity: dict[str, int] = Field(
        default_factory=lambda: {sev.value: 0 for sev in Severity}
    )


class ScanResult(BaseModel):
    """Complete assessment record suitable for CLI reporting, JSON export, and APIs."""

    schema_version: str = "1.0.0"
    scan_id: str
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    status: ScanStatus = ScanStatus.COMPLETED
    asset: AssetInfo
    collector_results: dict[str, CollectorResult] = Field(default_factory=dict)
    evaluations: list[RuleEvaluationResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
