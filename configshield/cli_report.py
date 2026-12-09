"""Detailed terminal report: every check as TRUE / FALSE / UNABLE with its proof and fix,
plus a comparison with the previous scan of the same address."""
from __future__ import annotations

from dataclasses import dataclass

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import risk
from .drift import full_scans
from .models import Asset, CheckResult, Evidence, Finding
from .policies import get_rule

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan"}
LABEL = {"pass": ("TRUE", "bold green"), "fail": ("FALSE", "bold red"), "unable": ("UNABLE", "bold yellow")}

EVIDENCE_DRIVEN = ("Evidence-driven: every result below is backed by proof collected from the target - the "
                   "command or request that was run, what it returned, the value found and the value expected.")


@dataclass
class Comparison:
    previous_scan_id: int | None
    new: list[str]
    fixed: list[str]
    still: list[str]
    total_scans: int
    first_scan_at: str | None


def compare_with_previous(s: Session, asset: Asset) -> Comparison | None:
    scans = full_scans(s, asset.id)
    if not scans:
        return None
    cur = {r.rule_id: r.status for r in s.scalars(select(CheckResult).where(CheckResult.scan_id == scans[-1].id))}
    if len(scans) < 2:
        return Comparison(None, [k for k, v in cur.items() if v == "fail"], [], [], 1, str(scans[0].started_at)[:16])
    prev = {r.rule_id: r.status for r in s.scalars(select(CheckResult).where(CheckResult.scan_id == scans[-2].id))}
    new = sorted(k for k, v in cur.items() if v == "fail" and prev.get(k) != "fail")
    fixed = sorted(k for k, v in cur.items() if v == "pass" and prev.get(k) == "fail")
    still = sorted(k for k, v in cur.items() if v == "fail" and prev.get(k) == "fail")
    return Comparison(scans[-2].id, new, fixed, still, len(scans), str(scans[0].started_at)[:16])


FACT_KEYWORDS = {
    "web.hsts_max_age": ["strict-transport-security"],
    "web.clickjacking_protected": ["x-frame-options", "frame-ancestors"],
    "web.cookies.insecure": ["set-cookie"], "web.cookies.no_samesite": ["set-cookie"],
    "web.server_version_disclosed": ["server:"], "web.x_powered_by": ["x-powered-by"],
    "web.https_enabled": ["redirect chain"], "web.http_to_https": ["http ", "location", "not reachable"],
    "web.tls.legacy_accepted": ["legacy"], "web.cert.valid": ["certificate", "handshake"],
    "web.cert.days_left": ["notafter"], "web.tls.version": ["handshake"],
}
HEADER_NAMES = {"web.hsts_max_age": "Strict-Transport-Security", "web.clickjacking_protected": "X-Frame-Options / CSP frame-ancestors"}


def proof_lines(fact: str, content: str, limit: int = 3) -> list[str]:
    """The lines of raw evidence that show the value a rule tested."""
    lines = [l.rstrip() for l in content.splitlines() if l.strip()]
    if not lines:
        return []
    cmd = [lines[0]] if lines[0].startswith("$ ") else []
    key = fact.rsplit(".", 1)[-1].lower()
    variants = set(FACT_KEYWORDS.get(fact, [])) or {key, key.replace("_", "/"), key.replace("_", "-"), key.replace("_", " ")}
    hits = [l for l in lines[len(cmd):] if any(v in l.lower() for v in variants if len(v) > 2)]
    if hits:
        return cmd + [l[:140] for l in hits[:limit]]
    if fact.startswith("web.header.") or fact in HEADER_NAMES:
        name = HEADER_NAMES.get(fact) or fact.split(".", 2)[-1].title()
        got = [l.split(":", 1)[0] for l in lines if ":" in l and not l.startswith(("HTTP", "redirect"))][:8]
        return [next((l for l in lines if l.startswith("HTTP")), "")[:140],
                f"headers received: {', '.join(got)}"[:140], f"-> no '{name}' header in the response"]
    return cmd + [l[:140] for l in lines[len(cmd):len(cmd) + 2]]


def build(s: Session, asset: Asset):
    """Returns a Rich renderable (or a message string if the asset was never scanned)."""
    scans = full_scans(s, asset.id)
    if not scans:
        return f"'{asset.name}' has not been scanned yet. Run: configshield scan {asset.name}"
    scan = scans[-1]
    results = list(s.scalars(select(CheckResult).where(CheckResult.scan_id == scan.id)))
    evidence = {e.source: e.content for e in s.scalars(select(Evidence).where(Evidence.scan_id == scan.id))}
    findings = {f.rule_id: f for f in s.scalars(select(Finding).where(Finding.asset_id == asset.id))}
    order = {"fail": 0, "unable": 1, "pass": 2}
    rows = []
    for cr in results:
        r = get_rule(cr.rule_id)
        rows.append((cr, r))
    rows.sort(key=lambda x: (order[x[0].status], SEV_ORDER.get(x[1].severity if x[1] else "low", 9), x[0].rule_id))

    t_true = sum(cr.status == "pass" for cr, _ in rows)
    t_false = sum(cr.status == "fail" for cr, _ in rows)
    t_unable = sum(cr.status == "unable" for cr, _ in rows)
    head = Text()
    head.append(f"{asset.name}", style="bold")
    head.append(f"  ({asset.type}) {asset.target}\n")
    head.append(f"Scan #{scan.id} at {str(scan.started_at)[:16]}   ")
    head.append(f"{len(rows)} checks:  ")
    head.append(f"{t_true} TRUE", style="bold green")
    head.append("  ")
    head.append(f"{t_false} FALSE", style="bold red")
    head.append("  ")
    head.append(f"{t_unable} UNABLE", style="bold yellow")
    head.append(f"   posture {risk.posture(t_true, t_false)}%   highest risk {scan.risk_score} "
                f"({risk.level(scan.risk_score)})\n\n")
    head.append(EVIDENCE_DRIVEN, style="dim italic")
    parts = [Panel(head, title="ConfigShield detailed report", border_style="blue")]

    cmp = compare_with_previous(s, asset)
    if cmp:
        ct = Text()
        if cmp.previous_scan_id is None:
            ct.append("First scan of this address - no earlier findings to compare with.")
        else:
            ct.append(f"Compared with scan #{cmp.previous_scan_id} ({cmp.total_scans} scans of this address since "
                      f"{cmp.first_scan_at}):  ")
            ct.append(f"{len(cmp.new)} new", style="bold red")
            ct.append("  ")
            ct.append(f"{len(cmp.fixed)} fixed", style="bold green")
            ct.append("  ")
            ct.append(f"{len(cmp.still)} still present", style="yellow")
            if cmp.new:
                ct.append(f"\n  New: {', '.join(cmp.new)}", style="red")
            if cmp.fixed:
                ct.append(f"\n  Fixed: {', '.join(cmp.fixed)}", style="green")
        parts.append(Panel(ct, title="Compared with old findings", border_style="cyan"))

    for cr, r in rows:
        label, style = LABEL[cr.status]
        sev = r.severity if r else "-"
        if cr.status == "pass":
            continue
        body = Text()
        body.append(f"{label}", style=style)
        body.append("  ")
        body.append(f"{sev.upper()}", style=SEV_STYLE.get(sev, ""))
        body.append(f"  {cr.rule_id}  {r.title if r else ''}\n", style="bold")
        if cr.status == "unable":
            body.append(f"Not assessed: {cr.message}\n", style="yellow")
            body.append("Hint: run the Linux checks with --sudo, or check the connection, then rescan.\n", style="dim")
        else:
            body.append("Found:    ", style="bold")
            body.append(f"{cr.observed}\n", style="red")
            body.append("Expected: ", style="bold")
            body.append(f"{cr.expected}\n", style="green")
            f = findings.get(cr.rule_id)
            if f:
                body.append(f"Risk:     {f.risk_score} ({f.risk_level})   Status: {f.status.replace('_', ' ')}   "
                            f"Finding #{f.id}, first seen {str(f.first_seen_at)[:10]}"
                            + (f", reopened {f.reopened_count}x" if f.reopened_count else "") + "\n")
            src = f.evidence_source if f else ""
            lines = proof_lines(r.fact if r else "", evidence.get(src, "")) if src else []
            if lines:
                body.append(f"Proof ({src}):\n", style="bold")
                for l in lines:
                    body.append(f"    {l}\n", style="cyan")
            if r:
                refs = "  ".join(f"{k.upper()} {v}" for k, v in r.references.items())
                body.append("Fix:      ", style="bold")
                body.append(f"{r.remediation}\n")
                for c in r.fix_commands:
                    body.append(f"    {c}\n", style="green")
                body.append(f"Mapping:  {refs}", style="dim")
        parts.append(Panel(body, border_style="red" if cr.status == "fail" else "yellow", padding=(0, 1)))

    passed = Table(box=box.SIMPLE, show_edge=False, header_style="bold green", title="Checks that passed (TRUE)",
                   title_justify="left")
    for c in ("Result", "Rule", "Check", "Found"):
        passed.add_column(c, overflow="fold")
    for cr, r in rows:
        if cr.status == "pass":
            passed.add_row("[bold green]TRUE[/]", cr.rule_id, r.title if r else "", cr.observed[:60])
    parts.append(passed)
    return Group(*parts)
