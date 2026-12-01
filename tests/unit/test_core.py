"""Unit tests for ConfigShield core configuration, logging, and exceptions."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from configshield import __app_name__, __description__, __version__
from configshield.core.config import Settings
from configshield.core.exceptions import (
    CollectorError,
    ConfigShieldError,
    ConfigurationError,
    PolicyLoadError,
    PolicyValidationError,
    ReportError,
)
from configshield.core.logger import configure_logging, get_logger


def test_package_metadata() -> None:
    """Package identity metadata matches ConfigShield v0.1.0."""
    assert __app_name__ == "ConfigShield"
    assert __version__ == "0.1.0"
    assert "Configuration Risk and Drift Management" in __description__


def test_exception_hierarchy() -> None:
    """All domain exceptions inherit from ConfigShieldError and preserve detail."""
    err = PolicyValidationError("Invalid policy schema", detail="Missing rule_id")
    assert isinstance(err, ConfigShieldError)
    assert err.message == "Invalid policy schema"
    assert err.detail == "Missing rule_id"

    for exc_cls in (CollectorError, ConfigurationError, PolicyLoadError, ReportError):
        assert issubclass(exc_cls, ConfigShieldError)


def test_settings_defaults_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings load safe defaults and honor environment variable overrides."""
    monkeypatch.setenv("CONFIGSHIELD_LOG_LEVEL", "debug")
    monkeypatch.setenv("CONFIGSHIELD_LOG_DIR", "custom_logs")
    monkeypatch.setenv("CONFIGSHIELD_REPORT_DIR", "custom_reports")
    monkeypatch.setenv("CONFIGSHIELD_POLICY_DIR", "custom_policies")
    monkeypatch.setenv("CONFIGSHIELD_DEFAULT_ASSET_IMPORTANCE", "80")

    settings = Settings.from_env()
    assert settings.log_level == "DEBUG"
    assert settings.log_dir == Path("custom_logs")
    assert settings.report_dir == Path("custom_reports")
    assert settings.policy_dir == Path("custom_policies")
    assert settings.default_asset_importance == 80


def test_settings_rejects_invalid_env_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid log levels or non-numeric importance raise ConfigurationError."""
    monkeypatch.setenv("CONFIGSHIELD_LOG_LEVEL", "TRACE")
    with pytest.raises(ConfigurationError):
        Settings.from_env()

    monkeypatch.setenv("CONFIGSHIELD_LOG_LEVEL", "INFO")
    monkeypatch.setenv("CONFIGSHIELD_DEFAULT_ASSET_IMPORTANCE", "not-an-int")
    with pytest.raises(ConfigurationError):
        Settings.from_env()

    monkeypatch.setenv("CONFIGSHIELD_DEFAULT_ASSET_IMPORTANCE", "150")
    with pytest.raises(ConfigurationError):
        Settings.from_env()


def test_logging_configuration(tmp_path: Path) -> None:
    """Logger configures cleanly with optional file output."""
    null_logger = configure_logging(level="WARNING", log_to_file=False)
    assert null_logger.level == logging.WARNING
    assert any(isinstance(h, logging.NullHandler) for h in null_logger.handlers)

    file_logger = configure_logging(level="INFO", log_dir=tmp_path, log_to_file=True)
    child = get_logger("unit_test")
    child.info("Milestone 1 logger test entry")

    for handler in list(file_logger.handlers):
        handler.flush()
        handler.close()
        file_logger.removeHandler(handler)

    log_file = tmp_path / "configshield.log"
    assert log_file.exists()
    assert "Milestone 1 logger test entry" in log_file.read_text(encoding="utf-8")
