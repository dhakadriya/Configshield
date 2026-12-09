"""Policy (rule) loading and validation."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ..config import load_config

RULES_DIR = Path(__file__).parent / "rules"
OPERATORS = {"equals", "not_equals", "in", "not_in", "present", "absent", "empty", "gte", "lte",
             "regex", "not_regex", "mode_at_most"}
SEVERITIES = ("critical", "high", "medium", "low")
NEEDS_EXPECTED = OPERATORS - {"present", "absent", "empty"}


@dataclass
class Rule:
    id: str
    title: str
    asset_type: str
    fact: str
    operator: str
    severity: str
    category: str = "General"
    expected: Any = None
    scope: str = "network"          # network | local  (feeds the exposure factor)
    confidence: float = 1.0          # how reliable the collected evidence is for this check
    description: str = ""
    impact: str = ""
    attack: str = ""
    remediation: str = ""
    fix_commands: list[str] = field(default_factory=list)
    references: dict[str, str] = field(default_factory=dict)
    source_file: str = ""

    def expected_text(self) -> str:
        if self.operator == "present":
            return "header/value present"
        if self.operator == "absent":
            return "not present"
        if self.operator == "empty":
            return "none"
        if self.operator == "mode_at_most":
            return f"mode {self.expected} or stricter"
        sym = {"equals": "", "not_equals": "not ", "gte": ">= ", "lte": "<= ", "in": "one of ",
               "not_in": "none of ", "regex": "matches ", "not_regex": "does not match "}[self.operator]
        exp = self.expected
        if isinstance(exp, bool):
            exp = str(exp).lower()
        return f"{sym}{exp}"


class PolicyError(ValueError):
    pass


def _validate(raw: dict, src: str) -> Rule:
    missing = [k for k in ("id", "title", "asset_type", "fact", "operator", "severity") if k not in raw]
    if missing:
        raise PolicyError(f"{src}: rule {raw.get('id', '?')} missing fields {missing}")
    if raw["operator"] not in OPERATORS:
        raise PolicyError(f"{src}: rule {raw['id']} has unknown operator '{raw['operator']}'")
    if raw["severity"] not in SEVERITIES:
        raise PolicyError(f"{src}: rule {raw['id']} has invalid severity '{raw['severity']}'")
    if raw["operator"] in NEEDS_EXPECTED and "expected" not in raw:
        raise PolicyError(f"{src}: rule {raw['id']} needs an 'expected' value")
    known = {k: v for k, v in raw.items() if k in Rule.__dataclass_fields__}
    rule = Rule(**known, source_file=src)
    if not 0 < float(rule.confidence) <= 1:
        raise PolicyError(f"{src}: rule {rule.id} confidence must be in (0, 1]")
    return rule


def load_rules_from(paths: list[Path]) -> list[Rule]:
    rules: dict[str, Rule] = {}
    for d in paths:
        files = sorted(d.glob("*.yaml")) + sorted(d.glob("*.yml")) if d.is_dir() else [d]
        for f in files:
            data = yaml.safe_load(f.read_text()) or []
            if not isinstance(data, list):
                raise PolicyError(f"{f}: expected a list of rules")
            for raw in data:
                r = _validate(raw, f.name)
                if r.id in rules and rules[r.id].source_file != r.source_file:
                    pass  # a later directory overrides a built-in rule with the same id
                rules[r.id] = r
    return list(rules.values())


@lru_cache(maxsize=1)
def load_rules() -> tuple[Rule, ...]:
    dirs = [RULES_DIR] + [Path(p).expanduser() for p in load_config().extra_policy_dirs]
    return tuple(load_rules_from([d for d in dirs if d.exists()]))


def rules_for(asset_type: str) -> list[Rule]:
    return [r for r in load_rules() if r.asset_type == asset_type]


def get_rule(rule_id: str) -> Rule | None:
    return next((r for r in load_rules() if r.id == rule_id), None)
