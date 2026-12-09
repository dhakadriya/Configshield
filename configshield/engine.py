"""Deterministic policy engine: compares collected facts with rules.

The engine is the only component that decides Pass / Fail / Unable to Assess.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .collectors.base import Collection
from .policies import Rule

PASS, FAIL, UNABLE = "pass", "fail", "unable"


@dataclass
class Result:
    rule: Rule
    status: str
    observed: str
    expected: str
    message: str = ""
    source: str = ""


def show(v: Any) -> str:
    if v is None:
        return "not present"
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, list):
        return ", ".join(map(str, v)) if v else "none"
    return str(v)


def _norm(v: Any) -> Any:
    return v.strip().lower() if isinstance(v, str) else v


def check(rule: Rule, value: Any) -> bool:
    op, exp = rule.operator, rule.expected
    if op == "present":
        return value not in (None, "", [], False)
    if op == "absent":
        return value in (None, "", [], False)
    if op == "empty":
        return not value
    if op == "equals":
        return _norm(value) == _norm(exp)
    if op == "not_equals":
        return _norm(value) != _norm(exp)
    if op == "in":
        return _norm(value) in [_norm(x) for x in exp]
    if op == "not_in":
        return _norm(value) not in [_norm(x) for x in exp]
    if op == "gte":
        return value is not None and float(value) >= float(exp)
    if op == "lte":
        return value is not None and float(value) <= float(exp)
    if op == "regex":
        return value is not None and re.search(str(exp), str(value)) is not None
    if op == "not_regex":
        return value is None or re.search(str(exp), str(value)) is None
    if op == "mode_at_most":
        # every permission bit set on the file must also be allowed by the expected mode
        return (int(str(value), 8) & ~int(str(exp), 8)) == 0
    raise ValueError(f"unknown operator {op}")


def evaluate(rule: Rule, col: Collection) -> Result:
    src = col.fact_sources.get(rule.fact, "")
    if rule.fact not in col.facts:
        reason = col.unavailable.get(rule.fact, "evidence for this check was not collected")
        return Result(rule, UNABLE, "unavailable", rule.expected_text(), reason, src)
    value = col.facts[rule.fact]
    try:
        ok = check(rule, value)
    except (TypeError, ValueError) as e:
        return Result(rule, UNABLE, show(value), rule.expected_text(), f"could not compare value: {e}", src)
    return Result(rule, PASS if ok else FAIL, show(value), rule.expected_text(), "", src)


def evaluate_all(rules: list[Rule], col: Collection) -> list[Result]:
    return [evaluate(r, col) for r in rules]
