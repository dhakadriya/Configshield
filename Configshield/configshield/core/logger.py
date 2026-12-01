"""Structured application logging configuration for ConfigShield."""

from __future__ import annotations

import logging
from pathlib import Path

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"


def configure_logging(
    *,
    level: str = "INFO",
    log_dir: Path | None = None,
    log_to_file: bool = False,
) -> logging.Logger:
    """Configure the root ``configshield`` logger.

    File logging is optional so CLI inspection commands stay side-effect free unless
    explicitly enabled, and no secrets are ever emitted by logger configuration.
    """
    logger = logging.getLogger("configshield")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    # Clear previously attached handlers when reconfiguring (e.g., in tests or verbose mode).
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    formatter = logging.Formatter(fmt=LOG_FORMAT, datefmt=DATE_FORMAT)

    if log_to_file and log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_dir / "configshield.log", encoding="utf-8")
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    else:
        logger.addHandler(logging.NullHandler())

    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger within the ``configshield`` namespace."""
    if name.startswith("configshield"):
        return logging.getLogger(name)
    return logging.getLogger(f"configshield.{name}")
