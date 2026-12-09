"""Configuration drift: compare the evidence snapshots and check results of two scans."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from .engine import show
from .models import CheckResult, Scan
from .policies import rules_for

_RANK = {"pass": 0, "unable": 1, "fail": 2}


@dataclass
class FactChange:
    fact: str
    change: str            # added | removed | modified
    before: str
    after: str
    rules: list[str] = field(default_factory=list)
    effect: str = "neutral"  # worsened | improved | neutral


@dataclass
class RuleChange:
    rule_id: str
    title: str
    severity: str
    before: str
    after: str
    effect: str


@dataclass
class DriftReport:
    asset_id: int
    from_scan: int
    to_scan: int
    from_time: str
    to_time: str
    fact_changes: list[FactChange]
    rule_changes: list[RuleChange]

    @property
    def worsened(self) -> int:
        return sum(r.effect == "worsened" for r in self.rule_changes)

    @property
    def improved(self) -> int:
        return sum(r.effect == "improved" for r in self.rule_changes)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(worsened=self.worsened, improved=self.improved)
        return d


def full_scans(s: Session, asset_id: int) -> list[Scan]:
    return list(s.scalars(select(Scan).where(Scan.asset_id == asset_id, Scan.kind == "full",
                                             Scan.status == "completed").order_by(Scan.id)))


def compare(s: Session, asset_id: int, from_id: int | None = None, to_id: int | None = None) -> DriftReport | None:
    scans = full_scans(s, asset_id)
    if to_id is None:
        if len(scans) < 2:
            return None
        to_scan = scans[-1]
    else:
        to_scan = s.get(Scan, to_id)
    if from_id is None:
        earlier = [x for x in scans if x.id < to_scan.id]
        if not earlier:
            return None
        from_scan = earlier[-1]
    else:
        from_scan = s.get(Scan, from_id)
    if not from_scan or not to_scan or from_scan.asset_id != asset_id or to_scan.asset_id != asset_id:
        raise ValueError("both scans must belong to this asset")

    a, b = from_scan.snapshot or {}, to_scan.snapshot or {}
    res_a = {r.rule_id: r.status for r in s.scalars(select(CheckResult).where(CheckResult.scan_id == from_scan.id))}
    res_b = {r.rule_id: r.status for r in s.scalars(select(CheckResult).where(CheckResult.scan_id == to_scan.id))}
    rules = {r.id: r for r in rules_for(to_scan.asset.type)}
    by_fact: dict[str, list[str]] = {}
    for r in rules.values():
        by_fact.setdefault(r.fact, []).append(r.id)

    rule_changes = []
    for rid in sorted(set(res_a) | set(res_b)):
        before, after = res_a.get(rid, "n/a"), res_b.get(rid, "n/a")
        if before == after:
            continue
        rk_b, rk_a = _RANK.get(before, 1), _RANK.get(after, 1)
        effect = "worsened" if rk_a > rk_b else "improved" if rk_a < rk_b else "neutral"
        r = rules.get(rid)
        rule_changes.append(RuleChange(rid, r.title if r else rid, r.severity if r else "-", before, after, effect))
    effect_by_rule = {rc.rule_id: rc.effect for rc in rule_changes}

    fact_changes = []
    for key in sorted(set(a) | set(b)):
        if key in a and key not in b:
            ch = FactChange(key, "removed", show(a[key]), "-")
        elif key in b and key not in a:
            ch = FactChange(key, "added", "-", show(b[key]))
        elif a[key] != b[key]:
            ch = FactChange(key, "modified", show(a[key]), show(b[key]))
        else:
            continue
        ch.rules = by_fact.get(key, [])
        effects = {effect_by_rule.get(r, "neutral") for r in ch.rules}
        ch.effect = "worsened" if "worsened" in effects else "improved" if "improved" in effects else "neutral"
        fact_changes.append(ch)

    return DriftReport(asset_id, from_scan.id, to_scan.id, str(from_scan.started_at), str(to_scan.started_at),
                       fact_changes, rule_changes)
