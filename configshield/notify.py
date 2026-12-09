"""E-mail delivery of reports to a client (manual, and automatic when a scan finds something new)."""
from __future__ import annotations

import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from html import escape

from sqlalchemy.orm import Session

from . import risk
from .cli_report import EVIDENCE_DRIVEN, compare_with_previous
from .config import load_config
from .drift import compare, full_scans
from .models import Asset, Finding, audit
from .reports import build

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


class EmailError(Exception):
    pass


def valid_email(addr: str) -> bool:
    return bool(EMAIL_RE.match(addr or ""))


def _send(msg: EmailMessage) -> None:
    c = load_config().smtp
    if not c.username:
        raise EmailError("e-mail is not set up. Run: configshield email setup --user you@gmail.com")
    password = os.environ.get(c.password_env, "")
    if not password:
        raise EmailError(f"the SMTP password is not set. Put your Gmail app password in the environment variable "
                         f"{c.password_env} (Windows: setx {c.password_env} \"xxxx xxxx xxxx xxxx\")")
    try:
        if c.ssl:
            with smtplib.SMTP_SSL(c.host, c.port, context=ssl.create_default_context(), timeout=30) as smtp:
                smtp.login(c.username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(c.host, c.port, timeout=30) as smtp:
                if c.starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if password != "-":  # "-" = server needs no login (local test servers)
                    smtp.login(c.username, password)
                smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as e:
        raise EmailError("login to the mail server failed: for Gmail use an app password, not your normal "
                         "password") from e
    except (smtplib.SMTPException, OSError) as e:
        raise EmailError(f"could not send e-mail via {c.host}:{c.port}: {e}") from e


def _summary(s: Session, asset: Asset, reason: str) -> tuple[str, str, str]:
    """(subject, plain text, html) describing the latest scan of an asset."""
    scans = full_scans(s, asset.id)
    scan = scans[-1] if scans else None
    findings = sorted((f for f in asset.findings if f.status in ("open", "acknowledged")), key=lambda f: -f.risk_score)
    cmp = compare_with_previous(s, asset)
    drift = compare(s, asset.id)
    subject = f"[ConfigShield] {asset.name}: {len(findings)} open misconfiguration(s)"
    if cmp and cmp.new:
        subject += f", {len(cmp.new)} new"
    lines = [f"ConfigShield assessment report for {asset.name} ({asset.target})", "", reason, ""]
    if scan:
        lines.append(f"Latest scan #{scan.id} at {str(scan.started_at)[:16]}: {scan.passed} passed, {scan.failed} failed, "
                     f"{scan.unable} unable to assess. Highest risk {scan.risk_score} ({risk.level(scan.risk_score)}).")
    if cmp and cmp.previous_scan_id:
        lines.append(f"Compared with the previous scan: {len(cmp.new)} new, {len(cmp.fixed)} fixed, "
                     f"{len(cmp.still)} still present.")
    if drift and drift.worsened:
        lines.append(f"Configuration drift: {drift.worsened} check(s) got worse since scan #{drift.from_scan}.")
    lines += ["", "Open findings (highest risk first):"]
    for f in findings[:15]:
        from .policies import get_rule
        r = get_rule(f.rule_id)
        lines.append(f" - [{f.severity.upper()}] {f.title} (found: {f.observed}; expected: {f.expected})")
        if r:
            lines.append(f"   Fix: {r.remediation}")
    if not findings:
        lines.append(" - none")
    lines += ["", "The full PDF report with evidence and remediation is attached.", "", EVIDENCE_DRIVEN]
    text = "\n".join(lines)
    html = "<div style='font-family:Arial,sans-serif;font-size:14px;color:#0f172a'>" + "".join(
        f"<p style='margin:4px 0'>{escape(l)}</p>" if l.strip() else "<br>" for l in lines) + "</div>"
    return subject, text, html


def send_report(s: Session, asset: Asset, to: str, reason: str = "Report requested by the administrator.",
                actor: str = "cli") -> str:
    if not valid_email(to):
        raise EmailError(f"'{to}' is not a valid e-mail address")
    c = load_config().smtp
    subject, text, html = _summary(s, asset, reason)
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, c.sender or c.username, to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    msg.add_attachment(build(s, [asset], "pdf"), maintype="application", subtype="pdf",
                       filename=f"configshield-{asset.name}.pdf")
    _send(msg)
    audit(s, "email.sent", f"{asset.name} report to {to}", actor)
    return subject


def send_test(to: str) -> None:
    if not valid_email(to):
        raise EmailError(f"'{to}' is not a valid e-mail address")
    c = load_config().smtp
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "[ConfigShield] test e-mail", c.sender or c.username, to
    msg.set_content("E-mail delivery from ConfigShield works.")
    _send(msg)


def after_scan(s: Session, asset: Asset, outcome, actor: str = "cli") -> str | None:
    """Automatic notification: e-mail the asset's client only when something new or worse was found.
    Returns a status message, or None when nothing was sent."""
    if not asset.notify_email or not load_config().smtp.auto_notify or outcome.scan.status != "completed":
        return None
    drift = compare(s, asset.id)
    worse = drift.worsened if drift else 0
    if not (outcome.new_findings or outcome.reopened or worse):
        return None
    why = []
    if outcome.new_findings:
        why.append(f"{len(outcome.new_findings)} new misconfiguration(s)")
    if outcome.reopened:
        why.append(f"{len(outcome.reopened)} fixed issue(s) came back")
    if worse:
        why.append(f"{worse} check(s) got worse since the last scan")
    reason = "Automatic notification: " + ", ".join(why) + "."
    try:
        send_report(s, asset, asset.notify_email, reason, actor)
        return f"e-mailed {asset.notify_email} ({', '.join(why)})"
    except EmailError as e:
        audit(s, "email.failed", f"{asset.name}: {e}", actor)
        return f"could not e-mail {asset.notify_email}: {e}"
