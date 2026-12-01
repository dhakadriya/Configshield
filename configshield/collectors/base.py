"""Base collector interface for ConfigShield evidence collection."""

from __future__ import annotations

from abc import ABC, abstractmethod

from configshield.models.evidence import CollectorResult


class BaseCollector(ABC):
    """Abstract base class for all read-only ConfigShield evidence collectors."""

    collector_name: str
    evidence_source: str

    @abstractmethod
    def collect(self) -> CollectorResult:
        """Collect structured evidence from the target without modifying state."""
