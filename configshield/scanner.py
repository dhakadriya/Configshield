"""Scan orchestration: collect -> evaluate -> score -> store snapshot -> update findings."""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import risk
from .collectors import CollectorError, collect
from .engine import FAIL, PASS, UNABLE, Result, evaluate_all
from .models import FINDING_STATUSES, Asset, CheckResult, Evidence, Finding, FindingEvent, Scan, audit, utcnow
from .policies import get_rule, rules_for


@dataclass
class ScanOutcome:
    scan: Scan
    results: list[Result]
    new_findings: list[str]
    verified: list[str]
    reopened: list[str]
    still_open: list[str] = field(default_factory=list)
    first_scan_of_address: bool = False


def _event(s: Session, f: Finding, event: str, detail: str, scan: Scan | None, actor: str = "system") -> None:
    s.add(FindingEvent(finding=f, event=event, detail=detail, scan_id=scan.id if scan else None, actor=actor))


def _apply_result(s: Session, asset: Asset, scan: Scan, r: Result, excerpt: str, out: ScanOutcome) -> None:
    f = s.scalar(select(Finding).where(Finding.asset_id == asset.id, Finding.rule_id == r.rule.id))
    if r.status == FAIL:
        rk = risk.score(r.rule.severity, asset.exposure, r.rule.scope, asset.importance, r.rule.confidence)
        if f is None:
            f = Finding(asset_id=asset.id, rule_id=r.rule.id, first_seen_scan_id=scan.id, first_seen_at=utcnow(),
                        status="open", reopened_count=0)
            s.add(f)
            out.new_findings.append(r.rule.id)
            _event(s, f, "detected", f"found {r.observed}, expected {r.expected}", scan)
        elif f.status == "verified":
            f.status = "open"
            f.verified_at = None
            f.reopened_count = (f.reopened_count or 0) + 1
            out.reopened.append(r.rule.id)
            _event(s, f, "reopened", f"misconfiguration came back: found {r.observed}", scan)
        else:
            out.still_open.append(r.rule.id)
            if f.observed != r.observed:
                _event(s, f, "changed", f"value changed from {f.observed} to {r.observed} (still failing)", scan)
        if f.observed != r.observed:
            f.explanation = None  # evidence changed: explanation must be regenerated
        f.title, f.severity = r.rule.title, r.rule.severity
        f.observed, f.expected = r.observed, r.expected
        f.evidence_source, f.evidence_excerpt = r.source, excerpt
        f.risk_score, f.risk_level, f.risk_breakdown = rk["score"], rk["level"], rk
        f.last_seen_scan_id, f.last_seen_at = scan.id, utcnow()
    elif r.status == PASS and f is not None and f.status != "verified":
        _event(s, f, "fixed", f"rescan passed: found {r.observed} (was {f.status.replace('_', ' ')})", scan)
        f.status = "verified"
        f.verified_at = utcnow()
        f.observed = r.observed
        f.last_seen_scan_id = scan.id
        out.verified.append(r.rule.id)


def set_status(s: Session, f: Finding, status: str, note: str = "", actor: str = "cli") -> None:
    """A person decides about a finding: acknowledged, accepted_risk, false_positive or open again."""
    if status not in FINDING_STATUSES or status == "verified":
        raise ValueError("status must be open, acknowledged, accepted_risk or false_positive "
                         "(verified is set only by a passing rescan)")
    if f.status == "verified" and status != "open":
        raise ValueError("this finding is already verified as fixed")
    old = f.status
    f.status, f.status_note = status, note or None
    _event(s, f, "status", f"{old.replace('_', ' ')} -> {status.replace('_', ' ')}" + (f": {note}" if note else ""),
           None, actor)
    audit(s, "finding.status", f"#{f.id} {old} -> {status}", actor)


def run_scan(s: Session, asset: Asset, only_rules: list[str] | None = None, actor: str = "cli") -> ScanOutcome:
    scan = Scan(asset_id=asset.id, kind="verify" if only_rules else "full", status="running")
    s.add(scan)
    s.flush()
    out = ScanOutcome(scan, [], [], [], [])
    out.first_scan_of_address = not only_rules and not s.scalar(
        select(Scan.id).where(Scan.asset_id == asset.id, Scan.id != scan.id, Scan.status == "completed").limit(1))
    try:
        col = collect(asset)
    except CollectorError as e:
        scan.status, scan.error, scan.finished_at = "failed", str(e), utcnow()
        audit(s, "scan.failed", f"{asset.name}: {e}", actor)
        return out
    except Exception as e:  # noqa: BLE001
        scan.status, scan.error, scan.finished_at = "failed", f"{type(e).__name__}: {e}", utcnow()
        audit(s, "scan.failed", f"{asset.name}: {e}", actor)
        return out

    for ev in col.evidence:
        s.add(Evidence(scan_id=scan.id, source=ev.source, content=ev.content, ok=ev.ok))
    rules = rules_for(asset.type)
    if only_rules:
        rules = [r for r in rules if r.id in only_rules]
    results = evaluate_all(rules, col)
    out.results = results
    for r in results:
        s.add(CheckResult(scan_id=scan.id, rule_id=r.rule.id, status=r.status, observed=r.observed,
                          expected=r.expected, message=r.message))
        _apply_result(s, asset, scan, r, col.excerpt(r.source), out)

    scan.snapshot = {k: v for k, v in col.facts.items()}
    scan.passed = sum(r.status == PASS for r in results)
    scan.failed = sum(r.status == FAIL for r in results)
    scan.unable = sum(r.status == UNABLE for r in results)
    fails = [risk.score(r.rule.severity, asset.exposure, r.rule.scope, asset.importance, r.rule.confidence)["score"]
             for r in results if r.status == FAIL]
    scan.risk_score = max(fails) if fails else 0.0
    scan.status, scan.finished_at = "completed", utcnow()
    audit(s, "scan.verify" if only_rules else "scan.completed",
          f"{asset.name}: {scan.passed} pass / {scan.failed} fail / {scan.unable} unable", actor)
    return out


def verify_finding(s: Session, finding: Finding, actor: str = "cli") -> tuple[str, ScanOutcome]:
    """Re-collect evidence and re-run only this finding's rule."""
    if get_rule(finding.rule_id) is None:
        raise ValueError(f"rule {finding.rule_id} no longer exists")
    out = run_scan(s, finding.asset, only_rules=[finding.rule_id], actor=actor)
    if out.scan.status != "completed":
        return "error", out
    status = out.results[0].status if out.results else UNABLE
    return {PASS: "verified", FAIL: "still_failing", UNABLE: "unable"}[status], out
