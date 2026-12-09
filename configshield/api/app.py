"""REST API used by the built-in dashboard. Same storage and engine as the CLI."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .. import __version__, risk
from ..auth import authenticate, make_token, read_token
from ..drift import compare, full_scans
from ..explain import explain as do_explain
from ..models import ACTIVE_STATUSES, Asset, AuditLog, CheckResult, Evidence, Finding, Scan, audit, session_scope, utcnow
from ..notify import EmailError, after_scan, send_report, valid_email
from ..validate import address_key, check_target
from ..policies import get_rule, load_rules
from ..reports import build, latest_full_scan
from ..scanner import run_scan, set_status, verify_finding

STATIC = Path(__file__).resolve().parent.parent / "dashboard" / "static"
app = FastAPI(title="ConfigShield API", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")
bearer = HTTPBearer(auto_error=False)


def current_user(cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> str:
    user = read_token(cred.credentials) if cred else None
    if not user:
        raise HTTPException(401, "Not authenticated")
    return user


# ------------------------------------------------------------------ serializers
def asset_out(s, a: Asset) -> dict:
    scans = full_scans(s, a.id)
    last = scans[-1] if scans else None
    open_n = s.scalar(select(func.count(Finding.id)).where(Finding.asset_id == a.id, Finding.status.in_(ACTIVE_STATUSES)))
    return {"id": a.id, "name": a.name, "type": a.type, "target": a.target, "importance": a.importance,
            "exposure": a.exposure, "local": a.local, "use_sudo": a.use_sudo, "ssh_user": a.ssh_user, "ssh_port": a.ssh_port,
            "tags": a.tags, "created_at": str(a.created_at), "open_findings": open_n,
            "notify_email": a.notify_email, "address_key": a.address_key, "archived": a.archived,
            "last_scan": scan_out(last) if last else None}


def scan_out(sc: Scan) -> dict:
    return {"id": sc.id, "asset_id": sc.asset_id, "started_at": str(sc.started_at), "finished_at": str(sc.finished_at),
            "status": sc.status, "kind": sc.kind, "error": sc.error, "passed": sc.passed, "failed": sc.failed,
            "unable": sc.unable, "risk_score": sc.risk_score, "risk_level": risk.level(sc.risk_score),
            "posture": risk.posture(sc.passed, sc.failed)}


def finding_out(f: Finding, full: bool = False) -> dict:
    d = {"id": f.id, "asset_id": f.asset_id, "asset": f.asset.name, "rule_id": f.rule_id, "title": f.title,
         "severity": f.severity, "status": f.status, "risk_score": f.risk_score, "risk_level": f.risk_level,
         "observed": f.observed, "expected": f.expected, "first_seen_at": str(f.first_seen_at),
         "last_seen_at": str(f.last_seen_at), "verified_at": str(f.verified_at) if f.verified_at else None,
         "reopened_count": f.reopened_count or 0, "status_note": f.status_note}
    if full:
        r = get_rule(f.rule_id)
        d.update(risk_breakdown=f.risk_breakdown, evidence_source=f.evidence_source,
                 evidence_excerpt=f.evidence_excerpt, explanation=f.explanation,
                 explanation_source=f.explanation_source, asset_target=f.asset.target,
                 events=[{"at": str(e.at)[:19], "event": e.event, "detail": e.detail, "actor": e.actor} for e in f.events],
                 rule={"category": r.category, "impact": r.impact, "attack": r.attack, "remediation": r.remediation,
                       "fix_commands": r.fix_commands, "references": r.references, "fact": r.fact,
                       "operator": r.operator, "scope": r.scope, "confidence": r.confidence} if r else None)
    return d


# ------------------------------------------------------------------ auth
class Login(BaseModel):
    username: str
    password: str


@app.get("/api/health", include_in_schema=False)
def health():
    """Liveness probe used by `configshield dashboard` to know the server is ready."""
    return {"ok": True}


@app.post("/api/auth/login")
def login(body: Login):
    with session_scope() as s:
        u = authenticate(s, body.username, body.password)
        audit(s, "login.ok" if u else "login.failed", body.username, actor=body.username)
    if not u:
        raise HTTPException(401, "Invalid username or password")
    return {"token": make_token(u.username), "username": u.username}


@app.get("/api/me")
def me(user: str = Depends(current_user)):
    return {"username": user, "version": __version__}


# ------------------------------------------------------------------ overview
@app.get("/api/summary")
def summary(user: str = Depends(current_user)):
    with session_scope() as s:
        assets = s.scalars(select(Asset).where(Asset.archived.is_(False))).all()
        live = select(Finding).join(Asset).where(Asset.archived.is_(False))
        open_f = s.scalars(live.where(Finding.status.in_(ACTIVE_STATUSES))).all()
        verified = len(s.scalars(live.where(Finding.status == "verified")).all())
        passed = failed = unable = 0
        categories: Counter = Counter()
        for a in assets:
            sc = latest_full_scan(s, a.id)
            if sc:
                passed, failed, unable = passed + sc.passed, failed + sc.failed, unable + sc.unable
        for f in open_f:
            r = get_rule(f.rule_id)
            categories[r.category if r else "Other"] += 1
        scans = s.scalars(select(Scan).join(Asset).where(Scan.kind == "full", Scan.status == "completed",
                                                          Asset.archived.is_(False)).order_by(Scan.id)).all()
        trend = [{"scan_id": sc.id, "asset": sc.asset.name, "at": str(sc.started_at)[:16], "failed": sc.failed,
                  "passed": sc.passed, "risk": sc.risk_score, "posture": risk.posture(sc.passed, sc.failed)}
                 for sc in scans[-30:]]
        top = sorted(open_f, key=lambda f: -f.risk_score)[:6]
        recent = s.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(8)).all()
        return {
            "assets": len(assets), "open_findings": len(open_f), "verified_findings": verified,
            "posture": risk.posture(passed, failed), "checks": {"passed": passed, "failed": failed, "unable": unable},
            "by_severity": {k: sum(f.severity == k for f in open_f) for k in ("critical", "high", "medium", "low")},
            "by_category": [{"category": k, "count": v} for k, v in categories.most_common()],
            "highest_risk": max((f.risk_score for f in open_f), default=0),
            "trend": trend, "top_findings": [finding_out(f) for f in top],
            "activity": [{"at": str(e.at)[:19], "actor": e.actor, "action": e.action, "detail": e.detail} for e in recent],
        }


# ------------------------------------------------------------------ assets
class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    type: Literal["web", "linux"]
    target: str = Field(min_length=1, max_length=500)
    importance: Literal["low", "medium", "high", "critical"] = "medium"
    exposure: Literal["internet", "internal"] = "internet"
    ssh_user: Optional[str] = None
    ssh_port: int = 22
    ssh_key_path: Optional[str] = None
    ssh_password_env: Optional[str] = None
    local: bool = False
    use_sudo: bool = False
    tags: str = ""
    notify_email: Optional[str] = None
    skip_check: bool = False
    authorized: bool = False


class TargetIn(BaseModel):
    type: Literal["web", "linux"]
    target: str = Field(min_length=1, max_length=500)
    ssh_port: int = 22
    local: bool = False


@app.post("/api/assets/check")
def check_address(body: TargetIn, user: str = Depends(current_user)):
    """Check an address (format, DNS, reachability) and say whether it was scanned before."""
    tc = check_target(body.type, body.target, body.ssh_port, body.local)
    known = None
    if tc.ok or all(c.ok for c in tc.checks if c.name.startswith("Address")):
        with session_scope() as s:
            a = s.scalar(select(Asset).where(Asset.address_key == address_key(body.type, tc.target, body.ssh_port, body.local)))
            if a:
                known = {"name": a.name.split("~archived")[0], "archived": a.archived, "scans": len(a.scans),
                         "findings": len(a.findings), "last_scan": str(a.scans[-1].started_at)[:16] if a.scans else None}
    return {"ok": tc.ok, "target": tc.target, "checks": [c.__dict__ for c in tc.checks], "known": known}


@app.get("/api/assets")
def list_assets(archived: bool = False, user: str = Depends(current_user)):
    with session_scope() as s:
        return [asset_out(s, a) for a in s.scalars(select(Asset).where(Asset.archived.is_(archived)).order_by(Asset.id))]


@app.post("/api/assets", status_code=201)
def add_asset(body: AssetIn, user: str = Depends(current_user)):
    if not body.authorized:
        raise HTTPException(400, "Confirm that you are authorized to assess this asset")
    if body.type == "linux" and not body.local and not body.ssh_user:
        raise HTTPException(400, "Linux assets need an SSH user, or 'local' for this machine")
    if body.notify_email and not valid_email(body.notify_email):
        raise HTTPException(400, f"'{body.notify_email}' is not a valid e-mail address")
    tc = check_target(body.type, body.target, body.ssh_port, body.local, network=not body.skip_check)
    if not tc.ok:
        raise HTTPException(400, "Wrong or unreachable address: " + "; ".join(tc.problems))
    akey = address_key(body.type, tc.target, body.ssh_port, body.local)
    with session_scope() as s:
        same = s.scalar(select(Asset).where(Asset.address_key == akey))
        if same and not same.archived:
            raise HTTPException(409, f"This address is already registered as '{same.name}'")
        if s.scalar(select(Asset).where(Asset.name == body.name, Asset.archived.is_(False))):
            raise HTTPException(409, "An asset with this name already exists")
        fields = body.model_dump(exclude={"authorized", "target", "skip_check", "name"})
        if same:
            old = same.name.split("~archived")[0]
            for k, v in fields.items():
                setattr(same, k, v)
            same.name, same.target, same.address_key, same.archived, same.archived_at = body.name, tc.target, akey, False, None
            audit(s, "asset.relink", f"{body.name} reuses history of '{old}' ({akey})", actor=user)
            a = same
        else:
            a = Asset(**fields, name=body.name, target=tc.target, address_key=akey)
            s.add(a)
            audit(s, "asset.add", f"{a.name} {a.type} {a.target}", actor=user)
        s.flush()
        out = asset_out(s, a)
        out["relinked"] = bool(same)
        return out


@app.patch("/api/assets/{asset_id}")
def update_asset(asset_id: int, body: dict, user: str = Depends(current_user)):
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        if "notify_email" in body:
            e = body["notify_email"] or None
            if e and not valid_email(e):
                raise HTTPException(400, f"'{e}' is not a valid e-mail address")
            a.notify_email = e
            audit(s, "asset.notify", f"{a.name} -> {e}", actor=user)
        return asset_out(s, a)


@app.delete("/api/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: int, purge: bool = False, user: str = Depends(current_user)):
    """Archive an asset (its history is kept and re-linked if the address is added again)."""
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        if purge:
            audit(s, "asset.purge", a.name, actor=user)
            s.delete(a)
        else:
            audit(s, "asset.archive", a.name, actor=user)
            a.archived, a.archived_at, a.name = True, utcnow(), f"{a.name}~archived-{a.id}"
    return Response(status_code=204)


class EmailIn(BaseModel):
    to: str


@app.post("/api/assets/{asset_id}/email")
def email_report(asset_id: int, body: EmailIn, user: str = Depends(current_user)):
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        try:
            subject = send_report(s, a, body.to, actor=user)
        except EmailError as e:
            raise HTTPException(400, str(e)) from e
        return {"sent": True, "to": body.to, "subject": subject}


@app.post("/api/assets/{asset_id}/scan")
def scan_asset(asset_id: int, user: str = Depends(current_user)):
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        out = run_scan(s, a, actor=user)
        msg = after_scan(s, a, out, actor=user)
        return {"scan": scan_out(out.scan), "new_findings": out.new_findings, "verified": out.verified,
                "reopened": out.reopened, "still_open": out.still_open,
                "first_scan_of_address": out.first_scan_of_address, "email": msg}


@app.get("/api/assets/{asset_id}/scans")
def asset_scans(asset_id: int, user: str = Depends(current_user)):
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        return [scan_out(sc) for sc in reversed(a.scans)]


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: int, user: str = Depends(current_user)):
    with session_scope() as s:
        sc = s.get(Scan, scan_id) or _404("scan")
        results = []
        for cr in s.scalars(select(CheckResult).where(CheckResult.scan_id == sc.id)):
            r = get_rule(cr.rule_id)
            results.append({"rule_id": cr.rule_id, "title": r.title if r else cr.rule_id,
                            "severity": r.severity if r else "", "category": r.category if r else "",
                            "status": cr.status, "observed": cr.observed, "expected": cr.expected,
                            "message": cr.message})
        evidence = [{"source": e.source, "ok": e.ok, "content": e.content[:4000]}
                    for e in s.scalars(select(Evidence).where(Evidence.scan_id == sc.id))]
        return {**scan_out(sc), "asset": sc.asset.name, "results": results, "evidence": evidence}


@app.get("/api/assets/{asset_id}/drift")
def asset_drift(asset_id: int, from_scan: Optional[int] = None, to_scan: Optional[int] = None,
                user: str = Depends(current_user)):
    with session_scope() as s:
        s.get(Asset, asset_id) or _404("asset")
        try:
            rep = compare(s, asset_id, from_scan, to_scan)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        scans = [scan_out(x) for x in full_scans(s, asset_id)]
        return {"report": rep.to_dict() if rep else None, "scans": scans}


@app.get("/api/assets/{asset_id}/report")
def asset_report(asset_id: int, format: Literal["html", "pdf", "json"] = "pdf", user: str = Depends(current_user)):
    with session_scope() as s:
        a = s.get(Asset, asset_id) or _404("asset")
        data = build(s, [a], format)
        audit(s, "report", f"{a.name} ({format})", actor=user)
    media = {"html": "text/html", "pdf": "application/pdf", "json": "application/json"}[format]
    return Response(data, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="configshield-{a.name}.{format}"'})


@app.get("/api/report")
def all_report(format: Literal["html", "pdf", "json"] = "pdf", user: str = Depends(current_user)):
    with session_scope() as s:
        assets = s.scalars(select(Asset).where(Asset.archived.is_(False)).order_by(Asset.id)).all()
        if not assets:
            raise HTTPException(400, "No assets")
        data = build(s, assets, format)
    media = {"html": "text/html", "pdf": "application/pdf", "json": "application/json"}[format]
    return Response(data, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="configshield-all.{format}"'})


# ------------------------------------------------------------------ findings
@app.get("/api/findings")
def list_findings(status: str = "active", severity: Optional[str] = None, asset_id: Optional[int] = None,
                  user: str = Depends(current_user)):
    with session_scope() as s:
        q = select(Finding).join(Asset).where(Asset.archived.is_(False))
        if status == "active":
            q = q.where(Finding.status.in_(ACTIVE_STATUSES))
        elif status != "all":
            q = q.where(Finding.status == status)
        if severity:
            q = q.where(Finding.severity == severity)
        if asset_id:
            q = q.where(Finding.asset_id == asset_id)
        return [finding_out(f) for f in s.scalars(q.order_by(Finding.risk_score.desc()))]


@app.get("/api/findings/{fid}")
def get_finding(fid: int, user: str = Depends(current_user)):
    with session_scope() as s:
        return finding_out(s.get(Finding, fid) or _404("finding"), full=True)


@app.post("/api/findings/{fid}/explain")
def explain_finding(fid: int, refresh: bool = False, user: str = Depends(current_user)):
    with session_scope() as s:
        f = s.get(Finding, fid) or _404("finding")
        text, src = do_explain(f, refresh=refresh)
        audit(s, "finding.explain", f"#{fid} via {src}", actor=user)
        return {"explanation": text, "source": src}


class StatusIn(BaseModel):
    status: Literal["open", "acknowledged", "accepted_risk", "false_positive"]
    note: str = ""


@app.patch("/api/findings/{fid}/status")
def finding_status(fid: int, body: StatusIn, user: str = Depends(current_user)):
    with session_scope() as s:
        f = s.get(Finding, fid) or _404("finding")
        try:
            set_status(s, f, body.status, body.note, actor=user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        s.flush()
        return finding_out(f, full=True)


@app.post("/api/findings/{fid}/verify")
def verify(fid: int, user: str = Depends(current_user)):
    with session_scope() as s:
        f = s.get(Finding, fid) or _404("finding")
        result, out = verify_finding(s, f, actor=user)
        msg = out.results[0].message if out.results else (out.scan.error or "")
        return {"result": result, "message": msg, "finding": finding_out(f, full=True)}


# ------------------------------------------------------------------ policies & compliance
@app.get("/api/policies")
def policies(user: str = Depends(current_user)):
    return [{"id": r.id, "title": r.title, "asset_type": r.asset_type, "category": r.category, "severity": r.severity,
             "fact": r.fact, "operator": r.operator, "expected": r.expected, "references": r.references,
             "remediation": r.remediation} for r in load_rules()]


@app.get("/api/compliance")
def compliance(framework: Literal["nist", "cis", "owasp"] = "nist", user: str = Depends(current_user)):
    with session_scope() as s:
        controls: dict[str, dict] = {}
        for a in s.scalars(select(Asset).where(Asset.archived.is_(False))):
            sc = latest_full_scan(s, a.id)
            if not sc:
                continue
            for cr in s.scalars(select(CheckResult).where(CheckResult.scan_id == sc.id)):
                r = get_rule(cr.rule_id)
                ref = (r.references or {}).get(framework) if r else None
                if not ref:
                    continue
                ctls = [x.strip() for x in ref.split(",")] if framework == "nist" else [ref]
                for ctl in ctls:
                    d = controls.setdefault(ctl, {"control": ctl, "pass": 0, "fail": 0, "unable": 0, "rules": set()})
                    d[cr.status] += 1
                    d["rules"].add(cr.rule_id)
        out = []
        for d in sorted(controls.values(), key=lambda x: x["control"]):
            d["rules"] = sorted(d["rules"])
            d["state"] = "gap" if d["fail"] else "ok" if d["pass"] else "unknown"
            out.append(d)
        return out


@app.get("/api/activity")
def activity(limit: int = Query(50, le=500), user: str = Depends(current_user)):
    with session_scope() as s:
        return [{"at": str(e.at)[:19], "actor": e.actor, "action": e.action, "detail": e.detail}
                for e in s.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))]


def _404(what: str):
    raise HTTPException(404, f"{what} not found")


# ------------------------------------------------------------------ dashboard (single-page app)
if (STATIC / "assets").exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    f = STATIC / path
    if path and f.is_file() and STATIC in f.resolve().parents:
        return FileResponse(f)
    index = STATIC / "index.html"
    if index.exists():
        return FileResponse(index)
    return Response("<h3>Dashboard not built.</h3><p>Run <code>npm run build</code> in frontend/.</p>",
                    media_type="text/html")

