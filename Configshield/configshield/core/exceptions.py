"""Custom exception hierarchy for ConfigShield."""


class ConfigShieldError(Exception):
    """Base exception for all ConfigShield operational and domain errors."""

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail


class ConfigurationError(ConfigShieldError):
    """Raised when application settings or runtime configuration are invalid."""


class CollectorError(ConfigShieldError):
    """Raised when an evidence collector encounters an unexpected failure."""


class PolicyLoadError(ConfigShieldError):
    """Raised when policy files cannot be read or parsed safely."""


class PolicyValidationError(ConfigShieldError):
    """Raised when a YAML policy fails schema validation."""


class ReportError(ConfigShieldError):
    """Raised when report generation or export fails."""
