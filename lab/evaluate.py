"""Controlled-lab evaluation of the ConfigShield policy engine.

Runs the real collectors against the local lab websites and the Linux collector against
canned command outputs of a deliberately vulnerable and a hardened host, then compares every
check result with the ground truth defined by how the lab targets were built.

    python lab/evaluate.py            # prints a summary and writes lab/evaluation.json
"""
from __future__ import annotations

import json
import os
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["CONFIGSHIELD_HOME"] = tempfile.mkdtemp()

import labsite  # noqa: E402
from configshield.collectors import linux, web  # noqa: E402
from configshield.engine import evaluate_all  # noqa: E402
from configshield.policies import rules_for  # noqa: E402
from test_linux import VULNERABLE as _LV  # noqa: E402

# the unit-test profile, made worse so that every one of the 25 Linux rules is violated
LINUX_VULN = dict(_LV)
LINUX_VULN["sshd_config"] = _LV["sshd_config"] + "HostbasedAuthentication yes\n"
LINUX_VULN["file_modes"] = ("666 root root /etc/passwd\n644 root shadow /etc/shadow\n666 root root /etc/group\n"
                            "644 root shadow /etc/gshadow\n644 root root /etc/ssh/sshd_config\n644 root root /etc/crontab\n")

LINUX_HARDENED = {
    "os_release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\n',
    "kernel": "Linux 5.15.0 x86_64\n",
    "sshd_config": "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\n"
                   "MaxAuthTries 4\nHostbasedAuthentication no\nIgnoreRhosts yes\n",
    "passwd": "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
    "shadow": "root:$6$abc:19000:0:365:7:::\nbob:$6$def:19000:0:365:7:::\n",
    "sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
    "file_modes": "644 root root /etc/passwd\n640 root shadow /etc/shadow\n644 root root /etc/group\n"
                  "640 root shadow /etc/gshadow\n600 root root /etc/ssh/sshd_config\n600 root root /etc/crontab\n",
    "world_writable": "",
    "firewall": "ufw active\nfirewalld unknown\nnftables inactive\niptables unknown\n",
    "proc_tcp": "  sl  local_address rem_address   st\n   1: 00000000:0016 00000000:0000 0A\n",
    "packages": "openssh-server\nauditd\nlibpam-pwquality\n",
    "vsftpd": "",
    "login_defs": "PASS_MAX_DAYS 365\n",
    "pwquality": "minlen = 14\n",
    "auditd": "active\n",
    "sysctl": "ip_forward=0\nrandomize_va_space=2\n",
}

WEB_ALL = {"WEB-TLS-001", "WEB-TLS-002", "WEB-TLS-003", "WEB-TLS-004", "WEB-TLS-005", "WEB-HDR-001", "WEB-HDR-002",
           "WEB-HDR-003", "WEB-HDR-004", "WEB-HDR-005", "WEB-HDR-006", "WEB-INF-001", "WEB-INF-002", "WEB-INF-003",
           "WEB-CKE-001", "WEB-CKE-002"}
# Ground truth: the rules each lab target was deliberately built to violate.
GROUND_TRUTH_FAIL = {
    # HTTPS with a short self-signed certificate, TLS 1.0/1.1 still accepted, plain HTTP served on the HTTP port,
    # no security headers, version banners, exposed .git and .env, insecure cookie
    "web-vulnerable": WEB_ALL - {"WEB-TLS-001"},
    # plain HTTP only (TLS checks cannot be assessed and are not counted)
    "web-plain": {"WEB-TLS-001", "WEB-TLS-002", "WEB-HDR-001", "WEB-HDR-002", "WEB-HDR-003", "WEB-HDR-004",
                  "WEB-HDR-005", "WEB-HDR-006", "WEB-INF-001", "WEB-INF-002", "WEB-INF-003", "WEB-CKE-001", "WEB-CKE-002"},
    # trusted certificate from the lab CA, 365 days, TLS 1.2+, HTTP redirects to HTTPS, all headers and flags set
    "web-hardened": set(),
    "linux-vulnerable": {r for r in [
        "LNX-SSH-001", "LNX-SSH-002", "LNX-SSH-003", "LNX-SSH-004", "LNX-SSH-005", "LNX-SSH-006", "LNX-USR-001",
        "LNX-USR-002", "LNX-SUD-001", "LNX-PRM-001", "LNX-PRM-002", "LNX-PRM-003", "LNX-PRM-004", "LNX-PRM-005",
        "LNX-PRM-006", "LNX-PRM-007", "LNX-NET-001", "LNX-NET-002", "LNX-PKG-001", "LNX-FTP-001", "LNX-PWD-001",
        "LNX-PWD-002", "LNX-AUD-001", "LNX-KRN-001", "LNX-KRN-002"]},
    "linux-hardened": set(),
}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def fake_runner(outputs):
    class R:
        def __init__(self, asset):
            pass

        def run(self, name):
            return (0, outputs[name]) if outputs.get(name) else (1, "")

        def close(self):
            pass
    return R


def assess(kind: str, target, runs: int = 5, env: dict | None = None):
    times, results = [], None
    old = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        for _ in range(runs):
            t0 = time.perf_counter()
            if kind == "web":
                col = web.collect(SimpleNamespace(target=target))
            else:
                linux.Runner = fake_runner(target)
                col = linux.collect(SimpleNamespace(local=True))
            results = evaluate_all(rules_for(kind), col)
            times.append(time.perf_counter() - t0)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return results, times


def main() -> None:
    ca = labsite.make_ca()
    vp, pp, hp, plain_http, redirect_http = free_port(), free_port(), free_port(), free_port(), free_port()
    labsite.serve("vulnerable", vp, tls=True, background=True, legacy_tls=True)          # short self-signed cert
    labsite.serve("vulnerable", pp, tls=False, background=True)                         # plain HTTP site
    labsite.serve("vulnerable", plain_http, tls=False, background=True)                 # "port 80" of vulnerable site
    labsite.serve("hardened", hp, tls=True, background=True, ca=ca, cert_days=365)      # trusted lab-CA cert
    labsite.serve_redirect(redirect_http, hp)                                           # "port 80" of hardened site
    time.sleep(0.5)
    targets = {
        "web-vulnerable": ("web", f"https://127.0.0.1:{vp}", {"CONFIGSHIELD_HTTP_PORT": str(plain_http)}),
        "web-plain": ("web", f"http://127.0.0.1:{pp}", {}),
        "web-hardened": ("web", f"https://127.0.0.1:{hp}", {"CONFIGSHIELD_HTTP_PORT": str(redirect_http),
                                                             "SSL_CERT_FILE": ca["cert"]}),
        "linux-vulnerable": ("linux", LINUX_VULN, {}),
        "linux-hardened": ("linux", LINUX_HARDENED, {}),
    }
    out, total = {}, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unable": 0}
    coverage: dict[str, dict[str, list[str]]] = {}
    for name, (kind, tgt, env) in targets.items():
        results, times = assess(kind, tgt, env=env)
        truth = GROUND_TRUTH_FAIL[name]
        c = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unable": 0}
        mismatches = []
        for r in results:
            cov = coverage.setdefault(r.rule.id, {"title": r.rule.title, "fail": [], "pass": [], "unable": []})
            cov[r.status].append(name)
            if r.status == "unable":
                c["unable"] += 1
                continue
            positive, expected = r.status == "fail", r.rule.id in truth
            key = ("tp" if expected else "fp") if positive else ("fn" if expected else "tn")
            c[key] += 1
            if key in ("fp", "fn"):
                mismatches.append((r.rule.id, key, r.observed))
        for k in total:
            total[k] += c[k]
        out[name] = {"checks": len(results), **c, "mismatches": mismatches,
                     "median_seconds": round(statistics.median(times), 3)}
    tp, fp, fn = total["tp"], total["fp"], total["fn"]
    total["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
    total["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
    total["checks"] = sum(v["checks"] for v in out.values())
    total["rules"] = len(coverage)
    total["rules_seen_fail_and_pass"] = sum(1 for v in coverage.values() if v["fail"] and v["pass"])
    out["total"] = total
    out["coverage"] = coverage
    (ROOT / "lab" / "evaluation.json").write_text(json.dumps(out, indent=2))
    print(json.dumps({k: v for k, v in out.items() if k != "coverage"}, indent=2))
    missing = [k for k, v in coverage.items() if not (v["fail"] and v["pass"])]
    print("rules proven both ways:", total["rules_seen_fail_and_pass"], "/", total["rules"], "missing:", missing)


if __name__ == "__main__":
    main()
