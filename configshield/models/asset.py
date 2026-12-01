"""Asset domain models for ConfigShield."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class AssetType(StrEnum):
    """Supported assessment target asset types."""

    LINUX = "linux"


class AssetCriticality(StrEnum):
    """Asset criticality tier mapped to a default importance score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


CRITICALITY_IMPORTANCE_MAP: dict[AssetCriticality, int] = {
    AssetCriticality.LOW: 25,
    AssetCriticality.MEDIUM: 50,
    AssetCriticality.HIGH: 75,
    AssetCriticality.CRITICAL: 95,
}


class AssetInfo(BaseModel):
    """Target host identity and platform metadata collected at assessment time."""

    asset_id: str = Field(..., min_length=1, description="Stable asset identifier.")
    asset_type: AssetType = Field(default=AssetType.LINUX)
    hostname: str = Field(..., min_length=1)
    os_name: str
    distribution: str
    distribution_version: str
    distribution_id: str | None = None
    kernel_version: str
    architecture: str
    python_version: str
    execution_user: str
    effective_uid: int | None = None
    is_privileged: bool = False
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    importance_score: int = Field(default=50, ge=0, le=100)
    collected_at: datetime = Field(default_factory=utc_now)
