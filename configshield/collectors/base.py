"""Shared types for evidence collectors."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class EvidenceRecord:
    source: str          # where it came from, e.g. "cmd:sshd_config" or "http:GET https://x/"
    content: str         # raw output (truncated), kept as proof
    ok: bool = True


@dataclass
class Collection:
    """Facts extracted from evidence. A fact is a normalised value a rule can test."""
    facts: dict[str, Any] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)   # fact -> reason it could not be collected
    fact_sources: dict[str, str] = field(default_factory=dict)  # fact -> evidence source
    evidence: list[EvidenceRecord] = field(default_factory=list)

    def set(self, key: str, value: Any, source: str) -> None:
        self.facts[key] = value
        self.fact_sources[key] = source
        self.unavailable.pop(key, None)

    def missing(self, key: str, reason: str, source: str = "") -> None:
        if key not in self.facts:
            self.unavailable[key] = reason
            if source:
                self.fact_sources[key] = source

    def add_evidence(self, source: str, content: str, ok: bool = True) -> None:
        self.evidence.append(EvidenceRecord(source=source, content=(content or "")[:20000], ok=ok))

    def excerpt(self, source: str, limit: int = 1500) -> str:
        for ev in self.evidence:
            if ev.source == source:
                return ev.content[:limit]
        return ""


class CollectorError(Exception):
    """The target could not be reached at all."""
