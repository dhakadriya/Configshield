"""Address checks, history linked by address, tracking, detailed CLI report, e-mail, 41-rule coverage."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console
from sqlalchemy import select

from configshield.cli_report import build as build_cli
from configshield.models import Asset, Finding, session_scope
from configshield.scanner import run_scan, set_status
from configshield.validate import address_key, check_target

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("kind,target,fragment", [
    ("web", "htps//example.com", "malformed"),
    ("web", "192.168.1.300", "not a valid IP"),
    ("web", "example", "not a complete domain"),
    ("web", "https://exa mple.com", "spaces"),
    ("web", "ftp://example.com", "unsupported scheme"),
    ("web", "https://example.com:99999", "port number"),
    ("linux", "10.0.0.256", "not a valid IP"),
    ("linux", "https://server.example.com", "looks like a URL"),
    ("linux", "bad_host!.com", "not a valid domain"),
])
def test_wrong_addresses_are_rejected(kind, target, fragment):
    tc = check_target(kind, target, network=False)
    assert not tc.ok and fragment in " ".join(tc.problems)


def test_unknown_domain_and_closed_port():
    assert "was not found" in " ".join(check_target("web", "https://no-such-host.invalid").problems)
    tc = check_target("linux", "127.0.0.1", ssh_port=1)
    assert not tc.ok and "not reachable" in " ".join(tc.problems)


def test_good_address_and_address_key(lab_sites):
    tc = check_target("web", lab_sites["vulnerable"])
    assert tc.ok, tc.problems
    assert address_key("web", "HTTPS://Example.com/") == address_key("web", "example.com") == "https://example.com:443"
    assert address_key("linux", "10.0.0.5") == "ssh://10.0.0.5:22"


def _add(s, name, url):
    a = Asset(name=name, type="web", target=url, address_key=address_key("web", url))
    s.add(a)
    s.flush()
    return a


def test_history_relinks_and_tracking(lab_sites):
    with session_scope() as s:
        a = _add(s, "site", lab_sites["vulnerable"])
        run_scan(s, a)
        f = s.scalar(select(Finding).where(Finding.rule_id == "WEB-HDR-001"))
        set_status(s, f, "acknowledged", "planned")
        assert f.status == "acknowledged" and [e.event for e in f.events] == ["detected", "status"]
        with pytest.raises(ValueError):
            set_status(s, f, "verified")
        # archive, then the same address comes back under a new name: history is still there
        a.archived, a.name = True, "site~archived-1"
        s.flush()
        same = s.scalar(select(Asset).where(Asset.address_key == address_key("web", lab_sites["vulnerable"])))
        assert same.id == a.id and len(same.scans) == 1
        same.archived, same.name = False, "site-again"
        out = run_scan(s, same)
        assert not out.first_scan_of_address and out.new_findings == [] and len(out.still_open) >= 10
        # the site is fixed -> acknowledged finding is verified, with a 'fixed' event
        same.target = lab_sites["hardened"]
        out = run_scan(s, same)
        assert "WEB-HDR-001" in out.verified and f.status == "verified" and f.events[-1].event == "fixed"


def test_detailed_cli_report(lab_sites):
    with session_scope() as s:
        a = _add(s, "rep", lab_sites["vulnerable"])
        run_scan(s, a)
        c = Console(record=True, width=140)
        c.print(build_cli(s, a))
        text = c.export_text()
    assert "FALSE" in text and "TRUE" in text and "Evidence-driven" in text
    assert "Proof" in text and "GET /.git/HEAD -> 200  EXPOSED" in text and "Fix:" in text
    assert "no 'Strict-Transport-Security' header" in text


def test_email_report(lab_sites, monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            pass

        def login(self, u, p):
            assert p == "app-password"

        def send_message(self, msg):
            sent.append(msg)

    from configshield import notify
    from configshield.config import ensure_config, save_config
    cfg = ensure_config()
    cfg.smtp.username = "demo@gmail.com"
    save_config(cfg)
    monkeypatch.setenv("CONFIGSHIELD_SMTP_PASSWORD", "app-password")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    with session_scope() as s:
        a = _add(s, "mail", lab_sites["vulnerable"])
        a.notify_email = "client@example.com"
        out = run_scan(s, a)
        msg = notify.after_scan(s, a, out)          # new findings -> automatic e-mail
        assert msg and msg.startswith("e-mailed client@example.com")
        out = run_scan(s, a)
        assert notify.after_scan(s, a, out) is None  # nothing new -> no e-mail
        with pytest.raises(notify.EmailError):
            notify.send_report(s, a, "not-an-email")
    m = sent[0]
    assert m["To"] == "client@example.com" and "new" in m["Subject"]
    assert any(p.get_filename() == "configshield-mail.pdf" for p in m.iter_attachments())


def test_every_one_of_the_41_rules_is_proven_both_ways(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "lab" / "evaluate.py")], check=True, capture_output=True)
    ev = json.loads((ROOT / "lab" / "evaluation.json").read_text())
    t = ev["total"]
    assert t["rules"] == 41 and t["rules_seen_fail_and_pass"] == 41
    assert t["fp"] == 0 and t["fn"] == 0
