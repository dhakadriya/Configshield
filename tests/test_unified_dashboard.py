"""
Unified dashboard integration tests.
Run with the CLI server already started:
  configshield dashboard --port 8080 --no-browser &
  pytest tests/test_unified_dashboard.py -v
"""
from __future__ import annotations

import json
import urllib.request
from urllib.error import HTTPError, URLError

import pytest

BASE = "http://127.0.0.1:8080"
PASSWORD = "test1234"


def _get(path: str, token: str | None = None) -> dict | str:
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{BASE}{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        ct = r.headers.get("Content-Type", "")
        raw = r.read()
        return json.loads(raw) if "json" in ct else raw.decode()


def _post(path: str, body: dict, token: str | None = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode()
    req = urllib.request.Request(f"{BASE}{path}", data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


@pytest.fixture(scope="module")
def server_running():
    try:
        _get("/api/health")
    except URLError:
        pytest.skip("CLI dashboard not running on port 8080 — start it first: configshield dashboard --port 8080 --no-browser")


@pytest.fixture(scope="module")
def token(server_running):
    r = _post("/api/auth/login", {"username": "admin", "password": PASSWORD})
    return r["token"]


# ── T01 ──────────────────────────────────────────────────────────────────────
def test_health_endpoint(server_running):
    r = _get("/api/health")
    assert r == {"ok": True}, "Health endpoint must return {ok: true}"


# ── T02 ──────────────────────────────────────────────────────────────────────
def test_spa_served_with_new_build(server_running):
    html = _get("/")
    # New build uses data-theme="dark" (CSS-var based dual-theme system) instead of bg-black
    assert 'data-theme="dark"' in html, "SPA index.html must contain data-theme=dark attribute"
    assert "ConfigShield" in html
    assert "configshield.theme" in html, "Flash-prevention script must be present"


# ── T03 ──────────────────────────────────────────────────────────────────────
def test_login(server_running):
    r = _post("/api/auth/login", {"username": "admin", "password": PASSWORD})
    assert "token" in r
    assert r["username"] == "admin"


# ── T04 ──────────────────────────────────────────────────────────────────────
def test_me(token):
    r = _get("/api/me", token)
    assert r["username"] == "admin"
    assert "version" in r


# ── T05 ──────────────────────────────────────────────────────────────────────
def test_summary(token):
    r = _get("/api/summary", token)
    for key in ("assets", "open_findings", "posture", "by_severity", "trend", "top_findings"):
        assert key in r, f"Summary missing key: {key}"


# ── T06 ──────────────────────────────────────────────────────────────────────
def test_assets(token):
    r = _get("/api/assets", token)
    assert isinstance(r, list)
    assert len(r) > 0


# ── T07 ──────────────────────────────────────────────────────────────────────
def test_findings(token):
    r = _get("/api/findings?status=active", token)
    assert isinstance(r, list)


# ── T08 ──────────────────────────────────────────────────────────────────────
def test_policies(token):
    r = _get("/api/policies", token)
    assert isinstance(r, list)
    assert len(r) == 41, f"Expected 41 policy rules, got {len(r)}"


# ── T09 ──────────────────────────────────────────────────────────────────────
def test_spa_deep_link_fallback(server_running):
    """Any non-API path must return the SPA index.html (client-side routing)."""
    html = _get("/findings")
    assert '<div id="root">' in html, "Deep link must serve SPA root div"


# ── T10 ──────────────────────────────────────────────────────────────────────
def test_unauthenticated_401(server_running):
    with pytest.raises(HTTPError) as exc:
        _get("/api/summary")
    assert exc.value.code == 401


# ── T11 ──────────────────────────────────────────────────────────────────────
def test_scan_initiation(token):
    assets = _get("/api/assets", token)
    # Pick an asset that has a reachable target
    asset = next((a for a in assets if a.get("last_scan")), None)
    if asset is None:
        pytest.skip("No previously scanned asset available")
    r = _post(f"/api/assets/{asset['id']}/scan", {}, token)
    assert r["scan"]["status"] in ("completed", "failed"), "Scan must finish"


# ── T12 ──────────────────────────────────────────────────────────────────────
def test_drift_endpoint(token):
    assets = _get("/api/assets", token)
    asset = next((a for a in assets), None)
    if asset is None:
        pytest.skip("No assets")
    r = _get(f"/api/assets/{asset['id']}/drift", token)
    assert "scans" in r
    assert "report" in r


# ── T13 ──────────────────────────────────────────────────────────────────────
def test_compliance_mapping(token):
    for fw in ("nist", "cis", "owasp"):
        r = _get(f"/api/compliance?framework={fw}", token)
        assert isinstance(r, list), f"Compliance({fw}) must return a list"


# ── T14 ──────────────────────────────────────────────────────────────────────
def test_report_download(token):
    assets = _get("/api/assets", token)
    asset = next((a for a in assets if a.get("last_scan")), None)
    if asset is None:
        pytest.skip("No scanned asset for report")
    headers = {"Authorization": f"Bearer {token}"}
    req = urllib.request.Request(f"{BASE}/api/assets/{asset['id']}/report?format=json", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        assert r.status == 200
        data = json.loads(r.read())
        assert "findings" in data or "asset" in data


# ── T15 ──────────────────────────────────────────────────────────────────────
def test_activity_audit_log(token):
    r = _get("/api/activity?limit=50", token)
    assert isinstance(r, list)
    assert len(r) > 0
    assert all("action" in e and "at" in e for e in r)
