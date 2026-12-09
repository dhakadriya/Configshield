"""Assessment reports: JSON, HTML and PDF."""
from __future__ import annotations

import io
import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import __version__, risk
from .drift import compare
from .models import Asset, CheckResult, Finding, Scan
from .policies import get_rule

TEMPLATES = Path(__file__).parent / "templates"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def latest_full_scan(s: Session, asset_id: int) -> Scan | None:
    return s.scalar(select(Scan).where(Scan.asset_id == asset_id, Scan.kind == "full", Scan.status == "completed")
                    .order_by(Scan.id.desc()).limit(1))


def asset_report_data(s: Session, asset: Asset) -> dict:
    scan = latest_full_scan(s, asset.id)
    results = []
    if scan:
        for cr in s.scalars(select(CheckResult).where(CheckResult.scan_id == scan.id)):
            r = get_rule(cr.rule_id)
            results.append({"rule_id": cr.rule_id, "title": r.title if r else cr.rule_id,
                            "category": r.category if r else "", "severity": r.severity if r else "",
                            "status": cr.status, "observed": cr.observed, "expected": cr.expected,
                            "message": cr.message, "references": r.references if r else {}})
        results.sort(key=lambda x: ({"fail": 0, "unable": 1, "pass": 2}[x["status"]], SEV_ORDER.get(x["severity"], 9)))
    findings = sorted(s.scalars(select(Finding).where(Finding.asset_id == asset.id)),
                      key=lambda f: (f.status not in ("open", "acknowledged"), -f.risk_score))
    fdata = []
    for f in findings:
        r = get_rule(f.rule_id)
        fdata.append({"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity,
                      "status": f.status, "observed": f.observed, "expected": f.expected,
                      "risk_score": f.risk_score, "risk_level": f.risk_level, "risk_breakdown": f.risk_breakdown,
                      "evidence_source": f.evidence_source, "evidence_excerpt": f.evidence_excerpt,
                      "remediation": r.remediation if r else "", "fix_commands": r.fix_commands if r else [],
                      "references": r.references if r else {},
                      "first_seen": str(f.first_seen_at)[:16], "verified_at": str(f.verified_at)[:16] if f.verified_at else None,
                      "reopened_count": f.reopened_count or 0, "status_note": f.status_note,
                      "events": [{"at": str(e.at)[:16], "event": e.event, "detail": e.detail} for e in f.events]})
    drift = compare(s, asset.id)
    passed = scan.passed if scan else 0
    failed = scan.failed if scan else 0
    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "version": __version__,
        "asset": {"name": asset.name, "type": asset.type, "target": asset.target,
                  "importance": asset.importance, "exposure": asset.exposure},
        "scan": {"id": scan.id, "started_at": str(scan.started_at)[:19], "passed": scan.passed, "failed": scan.failed,
                 "unable": scan.unable, "risk_score": scan.risk_score,
                 "risk_level": risk.level(scan.risk_score)} if scan else None,
        "posture": risk.posture(passed, failed),
        "open_findings": sum(1 for f in fdata if f["status"] in ("open", "acknowledged")),
        "verified_findings": sum(1 for f in fdata if f["status"] == "verified"),
        "by_severity": {sev: sum(1 for f in fdata if f["status"] in ("open", "acknowledged") and f["severity"] == sev)
                        for sev in ("critical", "high", "medium", "low")},
        "results": results,
        "findings": fdata,
        "drift": drift.to_dict() if drift else None,
    }


def render_html(data: dict | list[dict]) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
    reports = data if isinstance(data, list) else [data]
    return env.get_template("report.html").render(reports=reports, generated_at=reports[0]["generated_at"]
                                                  if reports else "", version=__version__)


def render_pdf(html: str) -> bytes:
    from xhtml2pdf import pisa
    buf = io.BytesIO()
    result = pisa.CreatePDF(html, dest=buf, encoding="utf-8")
    if result.err:
        raise RuntimeError("PDF generation failed")
    return buf.getvalue()


def build(s: Session, assets: list[Asset], fmt: str) -> bytes:
    data = [asset_report_data(s, a) for a in assets]
    if fmt == "json":
        return json.dumps(data if len(data) > 1 else data[0], indent=2, default=str).encode()
    html = render_html(data)
    if fmt == "html":
        return html.encode()
    if fmt == "pdf":
        return render_pdf(html)
    raise ValueError("format must be json, html or pdf")
