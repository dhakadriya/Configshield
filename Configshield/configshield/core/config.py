"""Runtime configuration settings for ConfigShield."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field, field_validator

from configshield.core.exceptions import ConfigurationError

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class Settings(BaseModel):
    """Validated application settings independent of the CLI layer."""

    log_level: str = Field(default="INFO", description="Application logging level.")
    log_dir: Path = Field(default=Path("logs"), description="Directory for log files.")
    report_dir: Path = Field(default=Path("reports"), description="Directory for exported reports.")
    policy_dir: Path = Field(
        default=Path("policies/linux"), description="Default directory for Linux YAML policies."
    )
    default_asset_importance: int = Field(
        default=50,
        ge=0,
        le=100,
        description="Default normalized asset importance score (0-100).",
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        """Ensure the configured log level is a valid standard Python logging level."""
        normalized = value.strip().upper()
        if normalized not in _VALID_LOG_LEVELS:
            raise ValueError(
                f"Invalid log level '{value}'. Expected one of {sorted(_VALID_LOG_LEVELS)}."
            )
        return normalized

    @classmethod
    def from_env(cls) -> Settings:
        """Load configuration from environment variables with safe defaults."""
        raw_importance = os.getenv("CONFIGSHIELD_DEFAULT_ASSET_IMPORTANCE", "50")
        try:
            importance = int(raw_importance)
        except ValueError as exc:
            raise ConfigurationError(
                "CONFIGSHIELD_DEFAULT_ASSET_IMPORTANCE must be an integer between 0 and 100."
            ) from exc

        try:
            return cls(
                log_level=os.getenv("CONFIGSHIELD_LOG_LEVEL", "INFO"),
                log_dir=Path(os.getenv("CONFIGSHIELD_LOG_DIR", "logs")),
                report_dir=Path(os.getenv("CONFIGSHIELD_REPORT_DIR", "reports")),
                policy_dir=Path(os.getenv("CONFIGSHIELD_POLICY_DIR", "policies/linux")),
                default_asset_importance=importance,
            )
        except ValueError as exc:
            raise ConfigurationError(str(exc)) from exc
