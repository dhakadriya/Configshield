"""ConfigShield command-line interface."""
from __future__ import annotations

import json
import webbrowser
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from sqlalchemy import func, select

from . import __version__, risk
from .collectors.linux import ALLOWED_COMMANDS
from .config import config_path, ensure_config, load_config, save_config
from .drift import compare, full_scans
from .models import ACTIVE_STATUSES, Asset, AuditLog, CheckResult, Finding, User, audit, session_scope, utcnow
from .validate import address_key, check_target, host_of
from .policies import PolicyError, get_rule, load_rules, load_rules_from

app = typer.Typer(help="ConfigShield - evidence-driven configuration risk & drift management.",
                  no_args_is_help=True, rich_markup_mode="rich")
asset_app = typer.Typer(help="Register and manage authorized assets.", no_args_is_help=True)
policy_app = typer.Typer(help="Inspect and validate security policies.", no_args_is_help=True)
user_app = typer.Typer(help="Manage dashboard users.", no_args_is_help=True)
app.add_typer(asset_app, name="asset")
app.add_typer(policy_app, name="policy")
app.add_typer(user_app, name="user")
email_app = typer.Typer(help="Send reports to clients by e-mail.", no_args_is_help=True)
app.add_typer(email_app, name="email")
console = Console()

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan"}
STATUS_STYLE = {"pass": "green", "fail": "bold red", "unable": "dim", "open": "bold red", "verified": "green",
                "acknowledged": "yellow", "accepted_risk": "magenta", "false_positive": "blue"}


class AssetType(str, Enum):
    web = "web"
    linux = "linux"


class Level(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Exposure(str, Enum):
    internet = "internet"
    internal = "internal"


class Fmt(str, Enum):
    html = "html"
    pdf = "pdf"
    json = "json"
    cli = "cli"


class FStatus(str, Enum):
    open = "open"
    acknowledged = "acknowledged"
    accepted_risk = "accepted_risk"
    false_positive = "false_positive"


def sev(text: str) -> str:
    return f"[{SEV_STYLE.get(text, '')}]{text.upper()}[/]"


def st(text: str) -> str:
    return f"[{STATUS_STYLE.get(text, '')}]{text.replace('_', ' ').upper()}[/]"


def _asset(s, name: str, archived: bool = False) -> Asset:
    """Find an asset by name, id, or address (URL / IP)."""
    q = select(Asset) if archived else select(Asset).where(Asset.archived.is_(False))
    a = s.scalar(q.where(Asset.name == name))
    if a is None and name.isdigit():
        a = s.scalar(q.where(Asset.id == int(name)))
    if a is None:
        keys = {address_key("web", name), address_key("linux", name)}
        a = s.scalar(q.where(Asset.address_key.in_(keys)))
    if a is None:
        console.print(f"[red]No asset named '{name}'. See [bold]configshield asset list[/].[/]")
        raise typer.Exit(1)
    return a


def _finding(s, fid: int) -> Finding:
    f = s.get(Finding, fid)
    if f is None:
        console.print(f"[red]No finding #{fid}.[/]")
        raise typer.Exit(1)
    return f


def version_cb(v: bool):
    if v:
        console.print(f"ConfigShield {__version__}")
        raise typer.Exit()


@app.callback()
def main(version: bool = typer.Option(False, "--version", callback=version_cb, is_eager=True,
                                      help="Show version and exit.")):
    pass


# ----------------------------------------------------------------------------- setup
@app.command()
def init(
    database_url: Optional[str] = typer.Option(None, help="SQLAlchemy URL, e.g. postgresql+psycopg://user:pw@host/db. "
                                                         "Default: SQLite in ~/.configshield"),
    admin_user: str = typer.Option("admin", help="Dashboard admin username."),
    admin_password: Optional[str] = typer.Option(None, help="Dashboard admin password (prompted if omitted)."),
):
    """Create the configuration, database and a dashboard admin account."""
    cfg = ensure_config()
    if database_url:
        cfg.database_url = database_url
        save_config(cfg)
    from .auth import set_user
    with session_scope() as s:
        has_user = s.scalar(select(func.count(User.id)))
        if not has_user or admin_password:
            pw = admin_password or typer.prompt(f"Password for dashboard user '{admin_user}'", hide_input=True,
                                                confirmation_prompt=True)
            try:
                set_user(s, admin_user, pw)
            except ValueError as e:
                console.print(f"[red]{e}[/]")
                raise typer.Exit(1)
        audit(s, "init", f"config at {config_path()}")
    console.print(Panel.fit(f"[bold green]ConfigShield is ready.[/]\nConfig:   {config_path()}\n"
                            f"Database: {load_config().db_url}\nPolicies: {len(load_rules())} rules loaded\n\n"
                            "Next: [bold]configshield asset add web https://example.com[/]",
                            title="configshield init", border_style="blue"))


# ----------------------------------------------------------------------------- assets
@asset_app.command("add")
def asset_add(
    type: AssetType = typer.Argument(..., help="web or linux"),
    target: str = typer.Argument(..., help="Website URL, or Linux host/IP ('localhost' with --local)"),
    name: Optional[str] = typer.Option(None, "--name", "-n", help="Short unique name (default: derived from target)"),
    importance: Level = typer.Option(Level.medium, help="Business importance of the asset"),
    exposure: Exposure = typer.Option(Exposure.internet, help="Is it reachable from the internet?"),
    user: Optional[str] = typer.Option(None, "--user", "-u", help="SSH username (linux)"),
    port: int = typer.Option(22, help="SSH port (linux)"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="Path to SSH private key (linux)"),
    password_env: Optional[str] = typer.Option(None, help="Name of an environment variable holding the SSH password"),
    local: bool = typer.Option(False, "--local", help="Assess THIS machine directly, without SSH (linux)"),
    sudo: bool = typer.Option(False, "--sudo", help="Run the read-only checks through 'sudo -n' (needed to read "
                                                    "/etc/shadow and sudoers)"),
    notify: Optional[str] = typer.Option(None, "--notify", help="Client e-mail to notify when a scan finds something new"),
    tags: str = typer.Option("", help="Comma-separated tags"),
    skip_check: bool = typer.Option(False, "--skip-check", help="Add even if the address cannot be reached now"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm you are authorized to assess this asset"),
):
    """Register an asset you are AUTHORIZED to assess. The address is checked first."""
    from .notify import valid_email
    if type == AssetType.linux and not local and not user:
        console.print("[red]Linux assets need --user (SSH) or --local.[/]")
        raise typer.Exit(1)
    if notify and not valid_email(notify):
        console.print(f"[red]'{notify}' is not a valid e-mail address.[/]")
        raise typer.Exit(1)
    with console.status(f"Checking address {target} ..."):
        tc = check_target(type.value, target, port, local, network=not skip_check)
    for c in tc.checks:
        console.print(f"  {'[green]OK[/]  ' if c.ok else '[red]FAIL[/]'} {c.name}: {c.detail}")
    if not tc.ok:
        bad_format = any(c.name.startswith("Address") or c.name == "SSH port" for c in tc.checks if not c.ok)
        console.print(f"[bold red]Wrong or unreachable address - asset not added.[/]"
                      + ("" if bad_format else " Fix the address, or add it anyway with --skip-check."))
        raise typer.Exit(1)
    target = tc.target
    if not yes and not typer.confirm(f"Do you have permission to assess '{target}'?"):
        raise typer.Exit(1)
    akey = address_key(type.value, target, port, local)
    name = name or (target.split("://")[-1].split("/")[0].split(":")[0].replace(".", "-") if not local else "this-host")
    with session_scope() as s:
        same = s.scalar(select(Asset).where(Asset.address_key == akey))
        if same and not same.archived:
            console.print(f"[red]This address is already registered as '{same.name}'.[/]")
            raise typer.Exit(1)
        clash = s.scalar(select(Asset).where(Asset.name == name, Asset.archived.is_(False)))
        if clash:
            console.print(f"[red]An asset named '{name}' already exists. Use --name.[/]")
            raise typer.Exit(1)
        fields = dict(type=type.value, target=target, importance=importance.value, exposure=exposure.value,
                      ssh_user=user, ssh_port=port, ssh_key_path=key, ssh_password_env=password_env, local=local,
                      use_sudo=sudo, tags=tags, notify_email=notify, address_key=akey)
        if same:  # an archived asset with the same address: bring its history back
            old_name = same.name.split("~archived")[0]
            for k, v in fields.items():
                setattr(same, k, v)
            same.name, same.archived, same.archived_at = name, False, None
            n_scans = len(same.scans)
            n_find = len(same.findings)
            last = str(same.scans[-1].started_at)[:16] if same.scans else "-"
            audit(s, "asset.relink", f"{name} reuses history of '{old_name}' ({akey})")
            console.print(Panel(f"This address was scanned before as [bold]{old_name}[/]: {n_scans} scan(s), "
                                f"{n_find} finding(s), last scan {last}.\nIts history is linked again - the next "
                                "scan will show what is [red]new[/], [green]fixed[/] and [yellow]still present[/].",
                                title="Known address", border_style="cyan"))
        else:
            s.add(Asset(name=name, **fields))
            audit(s, "asset.add", f"{name} {type.value} {target}")
        other = s.scalar(select(Asset).where(Asset.type != type.value, Asset.archived.is_(False),
                                             Asset.name != name)
                         .where(Asset.target.contains(host_of(type.value, target)))) if not local else None
        if other and host_of(other.type, other.target) == host_of(type.value, target):
            console.print(f"[dim]Note: the same host is also registered as {other.type} asset '{other.name}' "
                          "(kept separate because website and Linux checks are different rules).[/]")
    console.print(f"[green]Added[/] [bold]{name}[/] ({type.value}) -> {target}")


@asset_app.command("list")
def asset_list(archived: bool = typer.Option(False, "--archived", help="Show archived (removed) assets")):
    """List registered assets with their latest result."""
    with session_scope() as s:
        assets = s.scalars(select(Asset).where(Asset.archived.is_(archived)).order_by(Asset.id)).all()
        if not assets:
            console.print("No assets yet. Add one with [bold]configshield asset add[/].")
            return
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue")
        for c in ("Name", "Type", "Target", "Importance", "Exposure", "Last scan", "Pass", "Fail", "Open", "Risk"):
            t.add_column(c)
        for a in assets:
            scans = full_scans(s, a.id)
            last = scans[-1] if scans else None
            open_n = s.scalar(select(func.count(Finding.id)).where(Finding.asset_id == a.id,
                                                                   Finding.status.in_(ACTIVE_STATUSES)))
            t.add_row(a.name, a.type, a.target + (" (local)" if a.local else ""), a.importance, a.exposure,
                      str(last.started_at)[:16] if last else "-", str(last.passed) if last else "-",
                      str(last.failed) if last else "-", str(open_n),
                      f"{last.risk_score} {risk.level(last.risk_score)}" if last else "-")
        console.print(t)


@asset_app.command("remove")
def asset_remove(name: str, purge: bool = typer.Option(False, "--purge", help="Delete permanently instead of archiving"),
                 yes: bool = typer.Option(False, "--yes", "-y")):
    """Remove an asset. Its history is archived, so re-adding the same address links it again."""
    with session_scope() as s:
        a = _asset(s, name, archived=purge)
        if purge:
            if not yes and not typer.confirm(f"Permanently delete '{a.name}' and ALL its history?"):
                raise typer.Exit(1)
            s.delete(a)
            audit(s, "asset.purge", name)
            console.print(f"Deleted {name} permanently.")
            return
        if not yes and not typer.confirm(f"Remove '{a.name}'? (its history is kept in the archive)"):
            raise typer.Exit(1)
        a.archived, a.archived_at = True, utcnow()
        a.name = f"{a.name}~archived-{a.id}"
        audit(s, "asset.archive", name)
    console.print(f"Removed {name}. Its scan history is archived and will be linked again if the same address is added.")


@asset_app.command("notify")
def asset_notify(name: str, email: Optional[str] = typer.Argument(None, help="Client e-mail; omit with --off"),
                 off: bool = typer.Option(False, "--off", help="Stop automatic e-mails for this asset")):
    """Set the client e-mail that is notified automatically when a scan finds something new."""
    from .notify import valid_email
    with session_scope() as s:
        a = _asset(s, name)
        if off:
            a.notify_email = None
        elif not email or not valid_email(email):
            console.print("[red]Give a valid e-mail address, or --off.[/]")
            raise typer.Exit(1)
        else:
            a.notify_email = email
        audit(s, "asset.notify", f"{a.name} -> {a.notify_email}")
    console.print(f"Automatic notifications for {name}: [bold]{email if not off else 'off'}[/]")


# ----------------------------------------------------------------------------- scanning
@app.command()
def scan(names: list[str] = typer.Argument(None, help="Asset names (omit with --all)"),
         all_: bool = typer.Option(False, "--all", "-a", help="Scan every registered asset")):
    """Collect evidence, evaluate policies, score risk and record a snapshot."""
    from .scanner import run_scan
    with session_scope() as s:
        assets = (s.scalars(select(Asset).where(Asset.archived.is_(False)).order_by(Asset.id)).all() if all_
                  else [_asset(s, n) for n in names or []])
        if not assets:
            console.print("Name an asset or use --all.")
            raise typer.Exit(1)
        from .notify import after_scan
        for a in assets:
            with console.status(f"Scanning [bold]{a.name}[/] ({a.target}) ..."):
                out = run_scan(s, a)
            s.commit()  # keep each asset's results even if a later asset fails
            sc = out.scan
            if sc.status != "completed":
                console.print(Panel(f"[red]{sc.error}[/]", title=f"{a.name}: scan failed", border_style="red"))
                continue
            t = Table(box=box.SIMPLE, header_style="bold blue", show_edge=False)
            for c in ("Result", "Severity", "Rule", "Check", "Observed"):
                t.add_column(c, overflow="fold")
            order = {"fail": 0, "unable": 1, "pass": 2}
            for r in sorted(out.results, key=lambda r: (order[r.status], ["critical", "high", "medium", "low"].index(r.rule.severity))):
                t.add_row(st(r.status), sev(r.rule.severity), r.rule.id, r.rule.title,
                          (r.observed if r.status != "unable" else f"[dim]{r.message}[/]")[:70])
            console.print(Panel(t, title=f"[bold]{a.name}[/] - scan #{sc.id}", border_style="blue"))
            summary = (f"[green]{sc.passed} passed[/]  [red]{sc.failed} failed[/]  [dim]{sc.unable} unable to assess[/]   "
                       f"posture {risk.posture(sc.passed, sc.failed)}%   highest risk "
                       f"[{SEV_STYLE[risk.level(sc.risk_score)]}]{sc.risk_score} ({risk.level(sc.risk_score)})[/]")
            console.print(summary)
            if out.new_findings:
                console.print(f"New findings: {', '.join(out.new_findings)}")
            if out.verified:
                console.print(f"[green]Now passing (verified): {', '.join(out.verified)}[/]")
            if out.reopened:
                console.print(f"[red]Regressed (reopened): {', '.join(out.reopened)}[/]")
            if not out.first_scan_of_address:
                console.print(f"Compared with old findings: [red]{len(out.new_findings)} new[/]  "
                              f"[green]{len(out.verified)} fixed[/]  [yellow]{len(out.still_open)} still present[/]"
                              f"  [red]{len(out.reopened)} came back[/]")
            msg = after_scan(s, a, out)
            if msg:
                console.print(f"[cyan]E-mail:[/] {msg}")
            s.commit()
            console.print(f"[dim]Full report with proof and fixes: configshield report {a.name} -f cli[/]")
            console.print()


@app.command()
def findings(asset: Optional[str] = typer.Option(None, "--asset", "-a"),
             severity: Optional[Level] = typer.Option(None, "--severity", "-s"),
             status: str = typer.Option("active", help="active (open + acknowledged), open, acknowledged, "
                                                     "accepted_risk, false_positive, verified or all"),
             as_json: bool = typer.Option(False, "--json")):
    """List findings, highest risk first."""
    with session_scope() as s:
        q = select(Finding).join(Asset).where(Asset.archived.is_(False))
        if asset:
            q = q.where(Finding.asset_id == _asset(s, asset).id)
        if severity:
            q = q.where(Finding.severity == severity.value)
        if status == "active":
            q = q.where(Finding.status.in_(ACTIVE_STATUSES))
        elif status != "all":
            q = q.where(Finding.status == status)
        rows = s.scalars(q.order_by(Finding.risk_score.desc())).all()
        if as_json:
            print(json.dumps([{"id": f.id, "asset": f.asset.name, "rule_id": f.rule_id, "title": f.title,
                               "severity": f.severity, "status": f.status, "risk_score": f.risk_score,
                               "observed": f.observed, "expected": f.expected} for f in rows], indent=2))
            return
        if not rows:
            console.print("No findings match.")
            return
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue")
        for c in ("ID", "Asset", "Risk", "Severity", "Rule", "Title", "Status"):
            t.add_column(c, overflow="fold")
        for f in rows:
            t.add_row(str(f.id), f.asset.name, f"{f.risk_score}", sev(f.severity), f.rule_id, f.title, st(f.status))
        console.print(t)
        console.print("[dim]Details: configshield finding <ID>   Fix check: configshield verify <ID>   "
                      "Decide: configshield status <ID> acknowledged|accepted_risk|false_positive[/]")


@app.command("finding")
def finding_show(fid: int = typer.Argument(..., metavar="ID")):
    """Show a finding with its evidence, risk breakdown and remediation."""
    with session_scope() as s:
        f = _finding(s, fid)
        r = get_rule(f.rule_id)
        b = f.risk_breakdown or {}
        fac = b.get("factors", {})
        refs = "  ".join(f"[bold]{k.upper()}[/] {v}" for k, v in (r.references if r else {}).items())
        body = (f"{sev(f.severity)}  [bold]{f.title}[/]\n"
                f"Asset: {f.asset.name} ({f.asset.target})   Rule: {f.rule_id}   Status: {st(f.status)}\n\n"
                f"[bold]Observed:[/] [red]{f.observed}[/]\n[bold]Expected:[/] [green]{f.expected}[/]\n\n"
                f"[bold]Risk {f.risk_score} ({f.risk_level})[/] = 0.40x severity {fac.get('severity')} + "
                f"0.25x exposure {fac.get('exposure')} + 0.20x importance {fac.get('importance')} + "
                f"0.15x confidence {fac.get('confidence')}\n\n"
                f"[bold]Mapping:[/] {refs}\n[bold]Fix:[/] {r.remediation if r else ''}")
        if r and r.fix_commands:
            body += "\n" + "\n".join(f"  [cyan]{c}[/]" for c in r.fix_commands)
        body += (f"\n\nFirst seen {str(f.first_seen_at)[:16]}  Last seen {str(f.last_seen_at)[:16]}"
                 + (f"  Verified {str(f.verified_at)[:16]}" if f.verified_at else "")
                 + (f"  Reopened {f.reopened_count}x" if f.reopened_count else ""))
        console.print(Panel(body, title=f"Finding #{f.id}", border_style="blue"))
        if f.evidence_excerpt:
            console.print(Panel(f.evidence_excerpt[:2000], title=f"Evidence (proof) - {f.evidence_source}",
                                border_style="dim"))
        if f.events:
            tl = Table(box=box.SIMPLE, header_style="bold blue", title="Tracking timeline", title_justify="left")
            for c in ("When", "Event", "Detail", "By"):
                tl.add_column(c, overflow="fold")
            for e in f.events:
                tl.add_row(str(e.at)[:16], e.event, e.detail, e.actor)
            console.print(tl)
        if f.status_note:
            console.print(f"[bold]Note:[/] {f.status_note}")


@app.command("status")
def finding_status(fid: int = typer.Argument(..., metavar="ID"),
                   status: FStatus = typer.Argument(..., help="open, acknowledged, accepted_risk or false_positive"),
                   note: str = typer.Option("", "--note", "-n", help="Why (shown in the timeline and reports)")):
    """Record a decision about a finding (it stays tracked; a passing rescan still marks it verified)."""
    from .scanner import set_status
    with session_scope() as s:
        f = _finding(s, fid)
        try:
            set_status(s, f, status.value, note)
        except ValueError as e:
            console.print(f"[red]{e}[/]")
            raise typer.Exit(1)
    console.print(f"Finding #{fid} is now {st(status.value)}.")


@app.command()
def track(asset: str, show_all: bool = typer.Option(False, "--all", help="Include verified (fixed) findings")):
    """Misconfiguration tracking: when each problem was found, changed, fixed or came back."""
    from datetime import datetime
    with session_scope() as s:
        a = _asset(s, asset)
        rows = [f for f in a.findings if show_all or f.status != "verified"]
        if not rows:
            console.print(f"No {'tracked' if show_all else 'unresolved'} misconfigurations for {a.name}.")
            return
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue", title=f"{a.name} - misconfiguration tracking")
        for c in ("ID", "Severity", "Rule", "Status", "First found", "Days", "Last change", "Reopened", "Events"):
            t.add_column(c, overflow="fold")
        now = datetime.utcnow()
        for f in sorted(rows, key=lambda f: (f.status == "verified", -f.risk_score)):
            end = f.verified_at or now
            last = f.events[-1] if f.events else None
            t.add_row(str(f.id), sev(f.severity), f.rule_id, st(f.status), str(f.first_seen_at)[:10],
                      str((end - f.first_seen_at).days), f"{str(last.at)[:10]} {last.event}" if last else "-",
                      str(f.reopened_count or 0), str(len(f.events)))
        console.print(t)
        console.print("[dim]Timeline of one finding: configshield finding <ID>[/]")


@app.command()
def explain(fid: int = typer.Argument(..., metavar="ID"),
            refresh: bool = typer.Option(False, help="Regenerate instead of using the cached text")):
    """Explain a finding in plain language (AI if configured, built-in text otherwise)."""
    from .explain import explain as do_explain
    with session_scope() as s:
        f = _finding(s, fid)
        with console.status("Writing explanation ..."):
            text, src = do_explain(f, refresh=refresh)
        audit(s, "finding.explain", f"#{fid} via {src}")
    console.print(Panel(Markdown(text), title=f"Finding #{fid} - explanation ({src})", border_style="cyan"))


@app.command()
def verify(fid: int = typer.Argument(..., metavar="ID")):
    """Re-collect evidence and re-check one finding after you applied a fix."""
    from .scanner import verify_finding
    with session_scope() as s:
        f = _finding(s, fid)
        with console.status(f"Re-checking {f.rule_id} on {f.asset.name} ..."):
            result, out = verify_finding(s, f)
        if result == "verified":
            console.print(f"[bold green]VERIFIED[/] - #{fid} {f.title} now passes (observed: {f.observed}).")
        elif result == "still_failing":
            console.print(f"[bold red]STILL FAILING[/] - observed {f.observed}, expected {f.expected}.")
        elif result == "unable":
            console.print(f"[yellow]Unable to assess[/]: {out.results[0].message if out.results else ''}")
        else:
            console.print(f"[red]Scan failed:[/] {out.scan.error}")
            raise typer.Exit(1)


@app.command()
def drift(asset: str, from_scan: Optional[int] = typer.Option(None, "--from"),
          to_scan: Optional[int] = typer.Option(None, "--to"), as_json: bool = typer.Option(False, "--json")):
    """Show what changed between two full scans (default: the last two)."""
    with session_scope() as s:
        a = _asset(s, asset)
        rep = compare(s, a.id, from_scan, to_scan)
        if rep is None:
            console.print("Need at least two completed full scans of this asset.")
            raise typer.Exit(1)
        if as_json:
            print(json.dumps(rep.to_dict(), indent=2, default=str))
            return
        console.print(f"[bold]{a.name}[/]: scan #{rep.from_scan} ({rep.from_time[:16]}) -> "
                      f"#{rep.to_scan} ({rep.to_time[:16]})   "
                      f"[red]{rep.worsened} worsened[/]  [green]{rep.improved} improved[/]")
        if not rep.fact_changes and not rep.rule_changes:
            console.print("[green]No configuration drift.[/]")
            return
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue", title="Changed settings")
        for c in ("Setting", "Change", "Before", "After", "Effect", "Rules"):
            t.add_column(c, overflow="fold")
        eff = {"worsened": "[bold red]worsened[/]", "improved": "[green]improved[/]", "neutral": "[dim]neutral[/]"}
        for c in rep.fact_changes:
            t.add_row(c.fact, c.change, c.before[:50], c.after[:50], eff[c.effect], ", ".join(c.rules))
        console.print(t)
        if rep.rule_changes:
            t2 = Table(box=box.SIMPLE_HEAVY, header_style="bold blue", title="Check results that changed")
            for c in ("Rule", "Title", "Severity", "Before", "After", "Effect"):
                t2.add_column(c)
            for r in rep.rule_changes:
                t2.add_row(r.rule_id, r.title, sev(r.severity), st(r.before), st(r.after), eff[r.effect])
            console.print(t2)


@app.command()
def history(asset: str):
    """List the scans of an asset (name, URL or IP)."""
    with session_scope() as s:
        a = _asset(s, asset)
        console.print(f"[bold]{a.name}[/]  address key [cyan]{a.address_key}[/]  - history is linked to this address")
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue")
        for c in ("Scan", "Started", "Kind", "Status", "Pass", "Fail", "Unable", "Risk"):
            t.add_column(c)
        for sc in a.scans:
            t.add_row(f"#{sc.id}", str(sc.started_at)[:19], sc.kind, sc.status, str(sc.passed), str(sc.failed),
                      str(sc.unable), str(sc.risk_score))
        console.print(t)


@app.command()
def compliance(asset: Optional[str] = typer.Option(None, "--asset", "-a"),
               framework: str = typer.Option("nist", help="nist, cis or owasp")):
    """Summarise latest check results by compliance control."""
    from .reports import latest_full_scan
    with session_scope() as s:
        assets = [_asset(s, asset)] if asset else s.scalars(select(Asset).where(Asset.archived.is_(False))).all()
        controls: dict[str, dict[str, int]] = {}
        for a in assets:
            sc = latest_full_scan(s, a.id)
            if not sc:
                continue
            for cr in s.scalars(select(CheckResult).where(CheckResult.scan_id == sc.id)):
                r = get_rule(cr.rule_id)
                ref = (r.references or {}).get(framework) if r else None
                if not ref:
                    continue
                for ctl in [x.strip() for x in ref.split(",")] if framework == "nist" else [ref]:
                    d = controls.setdefault(ctl, {"pass": 0, "fail": 0, "unable": 0})
                    d[cr.status] += 1
        if not controls:
            console.print("No results yet - run a scan first.")
            return
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue", title=f"{framework.upper()} mapping")
        for c in ("Control", "Pass", "Fail", "Unable", "Status"):
            t.add_column(c, overflow="fold")
        for ctl, d in sorted(controls.items()):
            state = "[red]gaps[/]" if d["fail"] else "[green]ok[/]" if d["pass"] else "[dim]unknown[/]"
            t.add_row(ctl, str(d["pass"]), str(d["fail"]), str(d["unable"]), state)
        console.print(t)
        console.print("[dim]Mappings give context for audits; they do not certify compliance.[/]")


@app.command()
def report(asset: Optional[str] = typer.Argument(None, help="Asset name (omit with --all)"),
           all_: bool = typer.Option(False, "--all"),
           fmt: Fmt = typer.Option(Fmt.html, "--format", "-f", help="cli = detailed TRUE/FALSE report in the terminal"),
           output: Optional[Path] = typer.Option(None, "--output", "-o"),
           email: Optional[str] = typer.Option(None, "--email", "-e", help="E-mail the PDF report to this client")):
    """Generate a report: detailed in the terminal (cli), PDF, HTML or JSON - and optionally e-mail it."""
    from .reports import build
    with session_scope() as s:
        assets = (s.scalars(select(Asset).where(Asset.archived.is_(False)).order_by(Asset.id)).all() if all_
                  else [_asset(s, asset)] if asset else [])
        if not assets:
            console.print("Name an asset or use --all.")
            raise typer.Exit(1)
        if email:
            from .notify import EmailError, send_report
            for a in assets:
                try:
                    with console.status(f"E-mailing the {a.name} report to {email} ..."):
                        send_report(s, a, email)
                    console.print(f"[green]E-mailed[/] the {a.name} report (PDF attached) to [bold]{email}[/]")
                except EmailError as e:
                    console.print(f"[red]E-mail failed:[/] {e}")
                    raise typer.Exit(1)
            if fmt == Fmt.html and not output:
                return
        if fmt == Fmt.cli:
            from .cli_report import build as build_cli
            rec = Console(record=True, width=console.width) if output else console
            for a in assets:
                rec.print(build_cli(s, a))
            if output:
                output.write_text(rec.export_text())
                console.print(f"[green]Report written:[/] {output.resolve()}")
            audit(s, "report", f"{', '.join(a.name for a in assets)} (cli)")
            return
        data = build(s, assets, fmt.value)
        out = output or Path(f"configshield-report-{'all' if all_ else assets[0].name}.{fmt.value}")
        out.write_bytes(data)
        audit(s, "report", f"{out} ({fmt.value})")
    console.print(f"[green]Report written:[/] {out.resolve()}")


# ----------------------------------------------------------------------------- e-mail
@email_app.command("setup")
def email_setup(user: str = typer.Option(..., "--user", help="Sender account, e.g. you@gmail.com"),
                host: str = typer.Option("smtp.gmail.com"), port: int = typer.Option(587),
                sender: Optional[str] = typer.Option(None, "--from", help="From address (default: --user)"),
                password_env: str = typer.Option("CONFIGSHIELD_SMTP_PASSWORD",
                                                 help="Environment variable that holds the (app) password"),
                starttls: bool = typer.Option(True, "--starttls/--no-starttls"),
                auto: bool = typer.Option(True, "--auto/--no-auto", help="Automatic e-mails after scans")):
    """Configure the mail account used to send reports (Gmail by default)."""
    from .notify import valid_email
    if not valid_email(user) and "@" in user:
        console.print(f"[red]'{user}' is not a valid e-mail address.[/]")
        raise typer.Exit(1)
    cfg = ensure_config()
    cfg.smtp.host, cfg.smtp.port, cfg.smtp.username = host, port, user
    cfg.smtp.sender, cfg.smtp.password_env, cfg.smtp.starttls, cfg.smtp.auto_notify = sender or user, password_env, starttls, auto
    cfg.smtp.ssl = port == 465
    save_config(cfg)
    console.print(Panel(f"Mail server: {host}:{port}  account: {user}\n"
                        f"Password: read from the environment variable [bold]{password_env}[/] (never stored)\n\n"
                        "Gmail: Google Account > Security > 2-Step Verification > App passwords, then\n"
                        f"  Windows:  setx {password_env} \"abcd efgh ijkl mnop\"   (open a new terminal after)\n"
                        f"  Linux/Mac: export {password_env}='abcd efgh ijkl mnop'\n\n"
                        "Test it: configshield email test you@example.com", title="E-mail settings saved",
                        border_style="green"))


@email_app.command("test")
def email_test(to: str):
    """Send a test e-mail."""
    from .notify import EmailError, send_test
    try:
        send_test(to)
    except EmailError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    console.print(f"[green]Test e-mail sent to {to}.[/]")


# ----------------------------------------------------------------------------- database
@app.command("db")
def db_info():
    """Show how and where ConfigShield stores its data, and the history kept per address."""
    from .models import Evidence, FindingEvent, Scan
    cfg = load_config()
    with session_scope() as s:
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue", title="What is stored")
        for c in ("Table", "Rows", "Holds"):
            t.add_column(c)
        for model, holds in [(Asset, "registered addresses (active + archived), linked by address key"),
                             (Scan, "every scan, with a snapshot of all collected settings"),
                             (Evidence, "raw proof: command output, HTTP / TLS responses"),
                             (CheckResult, "TRUE / FALSE / UNABLE result of every rule in every scan"),
                             (Finding, "each misconfiguration tracked across scans"),
                             (FindingEvent, "tracking timeline: detected, changed, fixed, reopened, decisions"),
                             (AuditLog, "who did what and when")]:
            t.add_row(model.__tablename__, str(s.scalar(select(func.count()).select_from(model))), holds)
        url = cfg.db_url
        console.print(Panel(f"Database: [bold]{'SQLite file' if url.startswith('sqlite') else 'PostgreSQL / server'}[/]\n"
                            f"Location: {url.split('@')[-1]}", title="ConfigShield database", border_style="blue"))
        console.print(t)
        h = Table(box=box.SIMPLE, header_style="bold blue", title="History per address")
        for c in ("Address key", "Asset", "Status", "Scans", "Findings", "Last scan"):
            h.add_column(c, overflow="fold")
        for a in s.scalars(select(Asset).order_by(Asset.address_key)):
            h.add_row(a.address_key, a.name.split("~archived")[0], "archived" if a.archived else "active",
                      str(len(a.scans)), str(len(a.findings)), str(a.scans[-1].started_at)[:16] if a.scans else "-")
        console.print(h)


# ----------------------------------------------------------------------------- policies
@policy_app.command("list")
def policy_list(type: Optional[AssetType] = typer.Option(None, "--type", "-t")):
    """List the loaded rules."""
    t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue")
    for c in ("ID", "Type", "Severity", "Category", "Title", "NIST", "CIS / OWASP"):
        t.add_column(c, overflow="fold")
    for r in load_rules():
        if type and r.asset_type != type.value:
            continue
        t.add_row(r.id, r.asset_type, sev(r.severity), r.category, r.title, r.references.get("nist", ""),
                  r.references.get("cis", r.references.get("owasp", "")))
    console.print(t)


@policy_app.command("show")
def policy_show(rule_id: str):
    """Show one rule in full."""
    r = get_rule(rule_id)
    if not r:
        console.print(f"[red]No rule {rule_id}[/]")
        raise typer.Exit(1)
    console.print(Panel(
        f"{sev(r.severity)} [bold]{r.title}[/]\nType: {r.asset_type}  Category: {r.category}  Scope: {r.scope}  "
        f"Confidence: {r.confidence}\nCheck: [cyan]{r.fact}[/] {r.operator} {r.expected if r.expected is not None else ''}\n\n"
        f"[bold]Impact:[/] {r.impact}\n[bold]Attack:[/] {r.attack}\n[bold]Remediation:[/] {r.remediation}\n"
        + "\n".join(f"  [cyan]{c}[/]" for c in r.fix_commands)
        + "\n[bold]References:[/] " + "  ".join(f"{k.upper()} {v}" for k, v in r.references.items()),
        title=r.id, border_style="blue"))


@policy_app.command("validate")
def policy_validate(path: Path):
    """Validate a YAML rule file or directory before adding it."""
    try:
        rules = load_rules_from([path])
    except (PolicyError, Exception) as e:  # noqa: BLE001
        console.print(f"[red]Invalid:[/] {e}")
        raise typer.Exit(1)
    console.print(f"[green]OK[/] - {len(rules)} valid rule(s).")


@policy_app.command("commands")
def policy_commands():
    """Show the read-only command allow-list used on Linux targets."""
    t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue",
              title="Linux allow-list (the only commands ConfigShield ever runs)")
    t.add_column("Name")
    t.add_column("Command", overflow="fold")
    for k, v in ALLOWED_COMMANDS.items():
        t.add_row(k, v)
    console.print(t)


# ----------------------------------------------------------------------------- users & audit
@user_app.command("add")
def user_add(username: str, password: Optional[str] = typer.Option(None)):
    """Create a dashboard user or reset a password."""
    from .auth import set_user
    pw = password or typer.prompt("Password", hide_input=True, confirmation_prompt=True)
    with session_scope() as s:
        try:
            set_user(s, username, pw)
        except ValueError as e:
            console.print(f"[red]{e}[/]")
            raise typer.Exit(1)
        audit(s, "user.set", username)
    console.print(f"[green]User '{username}' saved.[/]")


@app.command()
def logs(limit: int = typer.Option(30, "--limit", "-n")):
    """Show the audit log."""
    with session_scope() as s:
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold blue")
        for c in ("When", "Actor", "Action", "Detail"):
            t.add_column(c, overflow="fold")
        for e in s.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)):
            t.add_row(str(e.at)[:19], e.actor, e.action, e.detail)
        console.print(t)


# ----------------------------------------------------------------------------- dashboard

def _port_free(host: str, port: int) -> bool:
    """Return True if no process is already listening on host:port."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) != 0


def _wait_ready(url: str, timeout: int = 30) -> bool:
    """Poll GET url until it returns 200 or timeout (seconds) elapses."""
    import time
    import urllib.request
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2)  # noqa: S310
            return True
        except Exception:  # noqa: BLE001
            time.sleep(0.4)
    return False


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", help="Bind address (keep 127.0.0.1 unless you need remote access)."),
    port: int = typer.Option(8080, help="Port to listen on."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open the browser automatically."),
    open_browser: bool = typer.Option(True, "--open/--no-open", hidden=True),  # kept for back-compat
):
    """Start the built-in web dashboard (production React build + Python API)."""
    import subprocess
    import sys
    import uvicorn

    ensure_config()
    with session_scope() as s:
        if not s.scalar(select(func.count(User.id))):
            console.print(
                Panel.fit(
                    "[yellow]No dashboard user yet.[/]\n"
                    "Run [bold]configshield init[/] first to create an admin account.",
                    title="ConfigShield", border_style="yellow",
                )
            )
            raise typer.Exit(1)

    # ── Build check ────────────────────────────────────────────────────────────
    from .api.app import STATIC  # local import to avoid circular
    index_html = STATIC / "index.html"
    if not index_html.exists():
        console.print(
            Panel.fit(
                "[yellow]Production frontend build not found.[/]\n\n"
                "Run the following commands to build it:\n\n"
                "  [bold]cd frontend[/]\n"
                "  [bold]npm install[/]\n"
                "  [bold]npm run build[/]\n\n"
                "Then run [bold]configshield dashboard[/] again.",
                title="ConfigShield — build required",
                border_style="yellow",
            )
        )
        raise typer.Exit(1)

    # ── Port conflict check ────────────────────────────────────────────────────
    if not _port_free(host, port):
        health_url = f"http://{'localhost' if host in ('127.0.0.1', '0.0.0.0') else host}:{port}/api/health"
        if _wait_ready(health_url, timeout=2):
            # A ConfigShield instance is already running on this port — just open it.
            url = f"http://{'localhost' if host in ('127.0.0.1', '0.0.0.0') else host}:{port}"
            console.print(
                Panel.fit(
                    f"Dashboard already running at [bold]{url}[/]",
                    title="ConfigShield", border_style="bright_yellow",
                )
            )
            if not no_browser and open_browser:
                try:
                    webbrowser.open(url)
                except Exception:  # noqa: BLE001
                    pass
            return
        console.print(
            Panel.fit(
                f"[red]Port {port} is already in use by a different process.[/]\n"
                f"Try [bold]configshield dashboard --port {port + 1}[/]",
                title="ConfigShield — port conflict", border_style="red",
            )
        )
        raise typer.Exit(1)

    # ── Launch ─────────────────────────────────────────────────────────────────
    display_host = "localhost" if host in ("127.0.0.1", "0.0.0.0") else host
    url = f"http://{display_host}:{port}"

    console.print(
        Panel.fit(
            f"[bold]ConfigShield[/] [dim]v{__version__}[/]\n\n"
            f"  Dashboard  [bold]{url}[/]\n"
            f"  API docs   [dim]{url}/api/docs[/]\n\n"
            "[dim]Press Ctrl+C to stop.[/]",
            title="[bold]◆ ConfigShield Dashboard[/]",
            border_style="yellow",
            padding=(1, 2),
        )
    )

    if not no_browser and open_browser:
        # Open browser once the server is ready, in a background thread.
        import threading
        health_url = f"http://{display_host}:{port}/api/health"
        def _open_when_ready():
            if _wait_ready(health_url, timeout=30):
                try:
                    webbrowser.open(url)
                except Exception:  # noqa: BLE001
                    pass
        threading.Thread(target=_open_when_ready, daemon=True).start()

    uvicorn.run(
        "configshield.api.app:app",
        host=host,
        port=port,
        log_level="warning",
    )


if __name__ == "__main__":
    app()
