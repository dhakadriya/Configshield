"""Linux collector tested with canned command output (no SSH server needed)."""
from types import SimpleNamespace

import pytest

from configshield.collectors import linux
from configshield.engine import evaluate_all
from configshield.policies import rules_for

VULNERABLE = {
    "os_release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\n',
    "kernel": "Linux 5.15.0 x86_64\n",
    "sshd_config": "#PermitRootLogin prohibit-password\nPermitRootLogin yes\nPasswordAuthentication yes\n"
                   "PermitEmptyPasswords yes\nX11Forwarding yes\nMaxAuthTries 10\n",
    "passwd": "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
    "shadow": "root:$6$abc:19000:0:99999:7:::\nbob::19000:0:99999:7:::\n",
    "sudoers": "root ALL=(ALL:ALL) ALL\nbob ALL=(ALL) NOPASSWD: ALL\n",
    "file_modes": "644 root root /etc/passwd\n644 root shadow /etc/shadow\n644 root root /etc/group\n"
                  "640 root shadow /etc/gshadow\n644 root root /etc/ssh/sshd_config\n644 root root /etc/crontab\n",
    "world_writable": "/etc/app.conf\n",
    "firewall": "ufw inactive\nfirewalld unknown\nnftables inactive\niptables unknown\n",
    # telnet (23 = 0x17) listening on 0.0.0.0, ssh on 22 (0x16)
    "proc_tcp": "  sl  local_address rem_address   st\n   0: 00000000:0017 00000000:0000 0A\n"
                "   1: 00000000:0016 00000000:0000 0A\n",
    "packages": "openssh-server\ntelnetd\nvsftpd\n",
    "vsftpd": "anonymous_enable=YES\n",
    "login_defs": "PASS_MAX_DAYS 99999\n",
    "pwquality": "",
    "auditd": "inactive\n",
    "sysctl": "ip_forward=1\nrandomize_va_space=0\n",
}


@pytest.fixture
def fake_runner(monkeypatch):
    def install(outputs):
        class FakeRunner:
            def __init__(self, asset):
                pass

            def run(self, name):
                return (0, outputs[name]) if outputs.get(name) else (1, "")

            def close(self):
                pass
        monkeypatch.setattr(linux, "Runner", FakeRunner)
    return install


def test_vulnerable_host_fails_expected_rules(fake_runner):
    fake_runner(VULNERABLE)
    col = linux.collect(SimpleNamespace(local=True))
    assert col.facts["linux.sshd.permitrootlogin"] == "yes"  # active line wins over the comment
    assert col.facts["linux.users.uid0_non_root"] == ["toor"]
    assert col.facts["linux.net.insecure_services"] == ["telnet/23"]
    status = {r.rule.id: r.status for r in evaluate_all(rules_for("linux"), col)}
    for rid in ["LNX-SSH-001", "LNX-SSH-002", "LNX-SSH-003", "LNX-SSH-004", "LNX-SSH-005", "LNX-USR-001",
                "LNX-USR-002", "LNX-SUD-001", "LNX-PRM-002", "LNX-PRM-005", "LNX-PRM-006", "LNX-PRM-007",
                "LNX-NET-001", "LNX-NET-002", "LNX-PKG-001", "LNX-FTP-001", "LNX-PWD-001", "LNX-PWD-002",
                "LNX-AUD-001", "LNX-KRN-001", "LNX-KRN-002"]:
        assert status[rid] == "fail", rid
    assert status["LNX-PRM-001"] == "pass"


def test_unreadable_files_become_unable_to_assess(fake_runner):
    outputs = dict(VULNERABLE)
    outputs["shadow"] = ""      # e.g. not root
    outputs["sudoers"] = ""
    outputs["sshd_config"] = ""
    fake_runner(outputs)
    col = linux.collect(SimpleNamespace(local=True))
    status = {r.rule.id: r.status for r in evaluate_all(rules_for("linux"), col)}
    assert status["LNX-USR-002"] == "unable"
    assert status["LNX-SUD-001"] == "unable"
    assert status["LNX-SSH-001"] == "unable"


def test_sshd_defaults_apply_when_directive_missing(fake_runner):
    outputs = dict(VULNERABLE, sshd_config="Port 22\n")
    fake_runner(outputs)
    col = linux.collect(SimpleNamespace(local=True))
    assert col.facts["linux.sshd.permitrootlogin"] == "prohibit-password"
    assert col.facts["linux.sshd.maxauthtries"] == 6


def test_only_allow_listed_commands_can_run():
    r = linux.Runner(SimpleNamespace(local=True))
    with pytest.raises(KeyError):
        r.run("rm -rf /")


def test_sudo_mode_wraps_command(monkeypatch):
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="x", stderr="")
    monkeypatch.setattr(linux.subprocess, "run", fake_run)
    linux.Runner(SimpleNamespace(local=True, use_sudo=True)).run("kernel")
    assert calls[0][2].startswith("sudo -n /bin/sh -c 'uname -srm'")
