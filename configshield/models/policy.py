"""Security policy and rule evaluation schema models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from configshield.models.asset import AssetType


class Severity(StrEnum):
    """Standard finding and policy severity classifications."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class AssessmentStatus(StrEnum):
    """Evaluation status for a single policy check."""

    PASS = "PASS"
    FAIL = "FAIL"
    UNABLE_TO_ASSESS = "UNABLE_TO_ASSESS"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class ComplianceReference(BaseModel):
    """Mapping from a policy rule to an external framework benchmark."""

    framework: str = Field(..., min_length=1)
    reference: str = Field(..., min_length=1)


class CheckCondition(BaseModel):
    """Declarative condition evaluated against collected evidence."""

    operator: str = Field(
        default="equals",
        description="Comparison operator supported by the policy evaluator.",
    )
    setting: str | None = None
    path: str | None = None
    field: str | None = None
    service_name: str | None = None
    expected_value: Any = None
    allowed_values: list[Any] | None = None
    case_insensitive: bool = True
    params: dict[str, Any] = Field(default_factory=dict)


class PolicyRule(BaseModel):
    """Schema-validated YAML security policy rule."""

    rule_id: str = Field(..., min_length=3, pattern=r"^[A-Z0-9-]+$")
    title: str = Field(..., min_length=3)
    description: str = Field(..., min_length=3)
    category: str = Field(..., min_length=2)
    asset_type: AssetType = AssetType.LINUX
    severity: Severity
    evidence_source: str = Field(..., min_length=2)
    check_condition: CheckCondition
    expected_value: Any = None
    failure_condition: str | None = None
    remediation: str = Field(..., min_length=3)
    compliance_reference: list[ComplianceReference] = Field(default_factory=list)
    enabled: bool = True
    rule_version: str = Field(default="1.0.0", min_length=1)
    exposure_score: int | None = Field(default=None, ge=0, le=100)
