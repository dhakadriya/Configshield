"""Linux configuration collector.

Runs ONLY the fixed, read-only commands in ALLOWED_COMMANDS, either over SSH (Paramiko)
or on this machine (local mode). Nothing on the target is ever modified, and no
user-supplied text is ever placed into a command.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path

from .base import Collection, CollectorError

ALLOWED_COMMANDS: dict[str, str] = {
    "os_release": "cat /etc/os-release",
    "kernel": "uname -srm",
    "sshd_config": "cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null",
    "passwd": "cat /etc/passwd",
    "shadow": "cat /etc/shadow",
    "sudoers": "cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null",
    "file_modes": "stat -c '%a %U %G %n' /etc/passwd /etc/shadow /etc/group /etc/gshadow "
                  "/etc/ssh/sshd_config /etc/crontab 2>/dev/null",
    "world_writable": "find /etc /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f "
                      "-perm -0002 2>/dev/null | head -n 100",
    "firewall": "for s in ufw firewalld nftables iptables; do printf '%s ' $s; "
                "systemctl is-active $s 2>/dev/null || echo unknown; done",
    "proc_tcp": "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null",
    "packages": "dpkg-query -W -f='${Package}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\n' 2>/dev/null",
    "vsftpd": "cat /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null",
    "login_defs": "cat /etc/login.defs",
    "pwquality": "cat /etc/security/pwquality.conf 2>/dev/null",
    "auditd": "systemctl is-active auditd 2>/dev/null || echo unknown",
    "sysctl": "printf 'ip_forward=%s\\n' \"$(cat /proc/sys/net/ipv4/ip_forward)\"; "
              "printf 'randomize_va_space=%s\\n' \"$(cat /proc/sys/kernel/randomize_va_space)\"",
}

INSECURE_PORTS = {21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind", 512: "rexec", 513: "rlogin", 514: "rsh"}
INSECURE_PACKAGES = {"telnetd", "inetutils-telnetd", "telnet-server", "rsh-server", "rsh-redone-server",
                     "nis", "ypserv", "tftp-server", "tftpd-hpa", "talkd", "xinetd"}

# OpenSSH defaults when a directive is not set (OpenSSH 7.0+)
SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6",
                 "ignorerhosts": "yes", "hostbasedauthentication": "no", "loglevel": "INFO"}


class Runner:
    """Executes allow-listed commands locally or over SSH."""

    def __init__(self, asset) -> None:
        self.asset = asset
        self.client = None
        if not asset.local:
            self._connect()

    def _connect(self) -> None:
        import paramiko
        a = self.asset
        password = os.environ.get(a.ssh_password_env) if a.ssh_password_env else None
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        known = Path.home() / ".ssh" / "known_hosts"
        if known.exists():
            try:
                client.load_host_keys(str(known))
            except Exception:
                pass
        # First contact with a lab host: accept and remember its key. Use a known_hosts entry in production.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(a.target, port=a.ssh_port or 22, username=a.ssh_user,
                           key_filename=os.path.expanduser(a.ssh_key_path) if a.ssh_key_path else None,
                           password=password, timeout=10, banner_timeout=10, auth_timeout=10,
                           look_for_keys=not (a.ssh_key_path or password), allow_agent=True)
        except Exception as e:  # noqa: BLE001
            raise CollectorError(f"SSH connection to {a.target}:{a.ssh_port} failed: {e}") from e
        self.client = client

    def run(self, name: str) -> tuple[int, str]:
        cmd = ALLOWED_COMMANDS[name]  # KeyError for anything not allow-listed, by design
        if getattr(self.asset, "use_sudo", False):
            # non-interactive sudo; fails cleanly (-> "unable to assess") if no rights are granted
            cmd = f"sudo -n /bin/sh -c {shlex.quote(cmd)}"
        if self.client is None:
            p = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=60)
            return p.returncode, (p.stdout or "") + (p.stderr if p.returncode and not p.stdout else "")
        _, stdout, stderr = self.client.exec_command(cmd, timeout=60)
        out = stdout.read().decode(errors="replace")
        code = stdout.channel.recv_exit_status()
        if code and not out:
            out = stderr.read().decode(errors="replace")
        return code, out

    def close(self) -> None:
        if self.client:
            self.client.close()


def _kv(text: str, sep: str = r"\s+") -> dict[str, str]:
    """First value wins (like sshd), keys lower-cased, comments ignored."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(sep, line, maxsplit=1)
        if len(parts) == 2:
            out.setdefault(parts[0].strip().lower(), parts[1].strip().strip('"'))
    return out


def _listening_ports(proc_text: str) -> list[dict]:
    seen, out = set(), []
    for line in proc_text.splitlines()[0:]:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A" or ":" not in cols[1]:
            continue
        addr_hex, port_hex = cols[1].rsplit(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        loopback = addr_hex in ("0100007F", "00000000000000000000000001000000")
        key = (port, loopback)
        if key in seen:
            continue
        seen.add(key)
        out.append({"port": port, "loopback_only": loopback})
    return sorted(out, key=lambda x: x["port"])


def collect(asset) -> Collection:
    c = Collection()
    runner = Runner(asset)
    raw: dict[str, tuple[int, str]] = {}
    try:
        for name in ALLOWED_COMMANDS:
            try:
                code, out = runner.run(name)
            except Exception as e:  # noqa: BLE001
                code, out = 1, f"error: {e}"
            raw[name] = (code, out)
            c.add_evidence(f"cmd:{name}", f"$ {ALLOWED_COMMANDS[name]}\n{out}", ok=(code == 0 and bool(out.strip())))
    finally:
        runner.close()

    def src(n: str) -> str:
        return f"cmd:{n}"

    def ok(n: str) -> bool:
        code, out = raw[n]
        return bool(out.strip()) and not out.startswith("error:") and "Permission denied" not in out[:300]

    # --- system info
    if ok("os_release"):
        osr = _kv(raw["os_release"][1], sep="=")
        c.set("linux.os", osr.get("pretty_name", "unknown"), src("os_release"))
    if ok("kernel"):
        c.set("linux.kernel", raw["kernel"][1].strip(), src("kernel"))

    # --- SSH daemon
    ssh_keys = list(SSHD_DEFAULTS)
    if ok("sshd_config"):
        cfg = _kv(raw["sshd_config"][1])
        for k in ssh_keys:
            c.set(f"linux.sshd.{k}", cfg.get(k, SSHD_DEFAULTS[k]), src("sshd_config"))
        c.set("linux.sshd.maxauthtries", int(re.sub(r"\D", "", cfg.get("maxauthtries", "6")) or 6), src("sshd_config"))
    else:
        for k in ssh_keys:
            c.missing(f"linux.sshd.{k}", "sshd_config not readable or SSH server not installed", src("sshd_config"))

    # --- accounts
    if ok("passwd"):
        users = [l.split(":") for l in raw["passwd"][1].splitlines() if l.count(":") >= 6]
        c.set("linux.users.uid0_non_root", [u[0] for u in users if u[2] == "0" and u[0] != "root"], src("passwd"))
    else:
        c.missing("linux.users.uid0_non_root", "/etc/passwd not readable", src("passwd"))
    if ok("shadow"):
        empty = [l.split(":")[0] for l in raw["shadow"][1].splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
        c.set("linux.users.empty_password", empty, src("shadow"))
    else:
        c.missing("linux.users.empty_password", "/etc/shadow requires root to read", src("shadow"))

    if ok("sudoers"):
        bad = [l.strip() for l in raw["sudoers"][1].splitlines()
               if not l.strip().startswith("#") and re.search(r"NOPASSWD:\s*ALL", l)]
        c.set("linux.sudo.nopasswd_all", bad, src("sudoers"))
    else:
        c.missing("linux.sudo.nopasswd_all", "sudoers requires root to read", src("sudoers"))

    # --- file permissions
    modes = {}
    if ok("file_modes"):
        for line in raw["file_modes"][1].splitlines():
            parts = line.split()
            if len(parts) == 4:
                modes[parts[3]] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    for path, key in [("/etc/passwd", "etc_passwd"), ("/etc/shadow", "etc_shadow"), ("/etc/group", "etc_group"),
                      ("/etc/gshadow", "etc_gshadow"), ("/etc/ssh/sshd_config", "sshd_config"),
                      ("/etc/crontab", "crontab")]:
        if path in modes:
            c.set(f"linux.perm.{key}", modes[path]["mode"], src("file_modes"))
        else:
            c.missing(f"linux.perm.{key}", f"{path} not found or not readable", src("file_modes"))

    code, out = raw["world_writable"]
    c.set("linux.files.world_writable", [l for l in out.splitlines() if l.startswith("/")], src("world_writable"))

    # --- firewall
    if ok("firewall"):
        states = dict(l.split(" ", 1) for l in raw["firewall"][1].splitlines() if " " in l)
        c.set("linux.firewall.active", any(v.strip() == "active" for v in states.values()), src("firewall"))
    else:
        c.missing("linux.firewall.active", "could not query firewall services", src("firewall"))

    # --- network services
    if ok("proc_tcp"):
        ports = _listening_ports(raw["proc_tcp"][1])
        c.set("linux.net.listening", [p["port"] for p in ports], src("proc_tcp"))
        c.set("linux.net.insecure_services",
              [f"{INSECURE_PORTS[p['port']]}/{p['port']}" for p in ports
               if p["port"] in INSECURE_PORTS and not p["loopback_only"]], src("proc_tcp"))
    else:
        c.missing("linux.net.insecure_services", "/proc/net/tcp not readable", src("proc_tcp"))

    if ok("packages"):
        pkgs = {l.strip() for l in raw["packages"][1].splitlines() if l.strip()}
        c.set("linux.pkg.insecure_installed", sorted(pkgs & INSECURE_PACKAGES), src("packages"))
    else:
        c.missing("linux.pkg.insecure_installed", "no dpkg or rpm package database found", src("packages"))

    vs = raw["vsftpd"][1] if ok("vsftpd") else ""
    c.set("linux.ftp.anonymous_enabled", _kv(vs, sep=r"\s*=\s*").get("anonymous_enable", "NO").upper() == "YES",
          src("vsftpd"))

    # --- password policy
    if ok("login_defs"):
        ld = _kv(raw["login_defs"][1])
        try:
            c.set("linux.pass.max_days", int(ld.get("pass_max_days", "99999")), src("login_defs"))
        except ValueError:
            c.missing("linux.pass.max_days", "PASS_MAX_DAYS not numeric", src("login_defs"))
    else:
        c.missing("linux.pass.max_days", "/etc/login.defs not readable", src("login_defs"))
    pq = _kv(raw["pwquality"][1], sep=r"\s*=\s*") if ok("pwquality") else {}
    try:
        c.set("linux.pass.min_length", int(pq.get("minlen", "0")), src("pwquality"))
    except ValueError:
        c.set("linux.pass.min_length", 0, src("pwquality"))

    # --- audit & kernel
    if ok("auditd"):
        c.set("linux.audit.auditd_active", raw["auditd"][1].strip().splitlines()[0] == "active", src("auditd"))
    if ok("sysctl"):
        sy = _kv(raw["sysctl"][1], sep="=")
        for k in ("ip_forward", "randomize_va_space"):
            if sy.get(k, "").isdigit():
                c.set(f"linux.kernel.{k}", int(sy[k]), src("sysctl"))
            else:
                c.missing(f"linux.kernel.{k}", "value not readable", src("sysctl"))
    return c


def command_listing() -> str:
    return "\n".join(f"{k:15} {v}" for k, v in ALLOWED_COMMANDS.items())
