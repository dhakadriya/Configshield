"""End-to-end: scan real local HTTPS lab sites, then drift, verification, reports and the API."""
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import select

from configshield.collectors import web
from configshield.drift import compare
from configshield.engine import evaluate_all
from configshield.models import Asset, Finding, session_scope
from configshield.policies import rules_for
from configshield.reports import build
from configshield.scanner import run_scan, verify_finding


def statuses(url):
    col = web.collect(SimpleNamespace(target=url))
    return {r.rule.id: r.status for r in evaluate_all(rules_for("web"), col)}, col


def test_vulnerable_site(lab_sites):
    st, col = statuses(lab_sites["vulnerable"])
    for rid in ["WEB-HDR-001", "WEB-HDR-002", "WEB-HDR-003", "WEB-HDR-004", "WEB-INF-001", "WEB-INF-002",
                "WEB-INF-003", "WEB-CKE-001", "WEB-CKE-002", "WEB-TLS-004", "WEB-TLS-005"]:
        assert st[rid] == "fail", rid
    assert set(col.facts["web.exposed_files"]) == {"/.git/HEAD", "/.env"}
    assert st["WEB-TLS-001"] == "pass"


def test_hardened_site(lab_sites):
    st, _ = statuses(lab_sites["hardened"])
    failing = {k for k, v in st.items() if v == "fail"}
    # self-signed, short-lived lab certificate is the only thing left
    assert failing == {"WEB-TLS-004", "WEB-TLS-005"}


def test_scan_drift_verify_report(lab_sites):
    with session_scope() as s:
        a = Asset(name="site", type="web", target=lab_sites["hardened"], importance="high")
        s.add(a)
        s.flush()
        run_scan(s, a)
        # the site gets misconfigured (simulated by pointing at the vulnerable server)
        a.target = lab_sites["vulnerable"]
        out = run_scan(s, a)
        assert "WEB-INF-003" in out.new_findings
        rep = compare(s, a.id)
        assert rep.worsened >= 10 and rep.improved == 0
        assert any(c.fact == "web.exposed_files" and c.effect == "worsened" for c in rep.fact_changes)

        # admin fixes it -> verify marks the finding verified
        f = s.scalar(select(Finding).where(Finding.rule_id == "WEB-INF-003"))
        a.target = lab_sites["hardened"]
        result, _ = verify_finding(s, f)
        assert result == "verified" and f.status == "verified" and f.verified_at

        # regression reopens it
        a.target = lab_sites["vulnerable"]
        out = run_scan(s, a)
        assert "WEB-INF-003" in out.reopened and f.status == "open" and f.reopened_count == 1

        assert build(s, [a], "pdf")[:4] == b"%PDF"
        assert b"ConfigShield Assessment Report" in build(s, [a], "html")


def test_api_requires_auth_and_scans(lab_sites):
    from configshield.api.app import app
    from configshield.auth import set_user
    with session_scope() as s:
        set_user(s, "admin", "Secret#123")
    c = TestClient(app)
    assert c.get("/api/summary").status_code == 401
    assert c.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    tok = c.post("/api/auth/login", json={"username": "admin", "password": "Secret#123"}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    r = c.post("/api/assets", headers=h, json={"name": "lab", "type": "web", "target": lab_sites["vulnerable"]})
    assert r.status_code == 400  # must confirm authorization
    r = c.post("/api/assets", headers=h, json={"name": "lab", "type": "web", "target": lab_sites["vulnerable"],
                                               "authorized": True})
    assert r.status_code == 201
    aid = r.json()["id"]
    assert c.post(f"/api/assets/{aid}/scan", headers=h).json()["scan"]["status"] == "completed"
    summary = c.get("/api/summary", headers=h).json()
    assert summary["open_findings"] > 5 and summary["by_severity"]["critical"] >= 1
    fid = c.get("/api/findings", headers=h).json()[0]["id"]
    detail = c.get(f"/api/findings/{fid}", headers=h).json()
    assert detail["evidence_excerpt"] and detail["rule"]["references"]
    assert "## Issue" in c.post(f"/api/findings/{fid}/explain", headers=h).json()["explanation"]
    assert c.get(f"/api/assets/{aid}/report?format=json", headers=h).status_code == 200
    assert c.get("/api/compliance?framework=nist", headers=h).json()
