"""Checks a target address before it is registered: format, DNS, reachability.

Also builds the *address key* that links scan history to an address rather than to an
asset's name, so a website or server that is registered again finds its old findings.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
TIMEOUT = 5


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class TargetCheck:
    type: str
    target: str                    # normalised target to store
    host: str = ""
    port: int | None = None
    checks: list[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    @property
    def problems(self) -> list[str]:
        return [f"{c.name}: {c.detail}" for c in self.checks if not c.ok]

    def add(self, name: str, ok: bool, detail: str) -> bool:
        self.checks.append(Check(name, ok, detail))
        return ok


def _host_problem(host: str) -> str | None:
    """None if `host` is a valid IP address or DNS name, otherwise what is wrong with it."""
    if not host:
        return "no host name or IP address given"
    h = host.strip("[]").lower()
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_unspecified or ip.is_multicast:
            return f"{h} is not a usable host address"
        return None
    except ValueError:
        pass
    labels = h.rstrip(".").split(".")
    if all(l.isdigit() for l in labels if l) or re.fullmatch(r"[\d.]+", h):
        return f"'{host}' is not a valid IP address (each part must be 0-255, four parts in total)"
    if len(h) > 253 or not all(LABEL.match(l) for l in labels):
        return f"'{host}' is not a valid domain name (only letters, digits and '-' between dots are allowed)"
    if len(labels) < 2 and h != "localhost":
        return f"'{host}' is not a complete domain name (did you mean '{h}.com'?)"
    if labels[-1].isdigit():
        return f"'{host}' has a numeric top-level domain"
    return None


def normalise_web(target: str) -> tuple[str | None, str | None]:
    """Returns (normalised URL, error)."""
    t = target.strip()
    if " " in t:
        return None, "the address contains spaces"
    if "//" in t and "://" not in t:
        return None, f"'{target}' is malformed (missing ':' after http/https): it should look like https://example.com"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:/(?!/)", t) or re.match(r"^https?//", t, re.I) or re.match(r"^https?:[^/]", t, re.I):
        return None, f"'{target}' is malformed: it should look like https://example.com"
    if "://" not in t:
        t = "https://" + t
    u = urlparse(t)
    if u.scheme.lower() not in ("http", "https"):
        return None, f"unsupported scheme '{u.scheme}': use http:// or https://"
    try:
        port = u.port
    except ValueError:
        return None, "the port number is not valid (must be 1-65535)"
    host = (u.hostname or "").lower()
    if (p := _host_problem(host)):
        return None, p
    netloc = host if port in (None, 80 if u.scheme == "http" else 443) else f"{host}:{port}"
    if ":" in host:  # IPv6
        netloc = f"[{host}]" + (f":{port}" if port else "")
    return f"{u.scheme.lower()}://{netloc}{u.path or ''}", None


def address_key(asset_type: str, target: str, ssh_port: int = 22, local: bool = False) -> str:
    """Stable identity of an address, used to link history across re-registrations."""
    if asset_type == "linux":
        if local:
            return f"local://{socket.gethostname().lower()}"
        return f"ssh://{target.strip().strip('[]').lower()}:{ssh_port or 22}"
    url, _ = normalise_web(target)
    u = urlparse(url or target)
    port = u.port or (443 if u.scheme == "https" else 80)
    return f"{u.scheme}://{(u.hostname or '').lower()}:{port}"


def host_of(asset_type: str, target: str) -> str:
    if asset_type == "web":
        return (urlparse(target if "://" in target else "https://" + target).hostname or "").lower()
    return target.strip().strip("[]").lower()


def check_target(asset_type: str, target: str, ssh_port: int = 22, local: bool = False,
                 network: bool = True) -> TargetCheck:
    """Validate an address. With network=False only the format is checked."""
    if asset_type == "linux" and local:
        tc = TargetCheck("linux", "localhost", host="localhost")
        tc.add("Address", True, "this machine (local mode, no SSH)")
        return tc

    if asset_type == "web":
        url, err = normalise_web(target)
        tc = TargetCheck("web", url or target)
        if not tc.add("Address format", err is None, err or f"valid URL: {url}"):
            return tc
        u = urlparse(url)
        tc.host, tc.port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    else:
        host = target.strip()
        tc = TargetCheck("linux", host.strip("[]").lower(), host=host.strip("[]").lower(), port=ssh_port or 22)
        if "://" in host or "/" in host:
            tc.add("Address format", False, f"'{target}' looks like a URL: give only the host name or IP (e.g. 192.168.1.10)")
            return tc
        err = _host_problem(host)
        if not tc.add("Address format", err is None, err or f"valid host: {tc.host}"):
            return tc
        if not 0 < (ssh_port or 22) < 65536:
            tc.add("SSH port", False, f"{ssh_port} is not a valid port (1-65535)")
            return tc

    if not network:
        return tc

    # DNS
    try:
        infos = socket.getaddrinfo(tc.host, tc.port, type=socket.SOCK_STREAM)
        ips = sorted({i[4][0] for i in infos})
        tc.add("DNS lookup", True, f"{tc.host} resolves to {', '.join(ips[:3])}")
    except socket.gaierror:
        tc.add("DNS lookup", False, f"domain or host '{tc.host}' was not found (check the spelling)")
        return tc

    # TCP
    try:
        with socket.create_connection((tc.host, tc.port), timeout=TIMEOUT) as sock:
            tc.add("Reachability", True, f"port {tc.port} is open")
            if asset_type == "linux":
                sock.settimeout(TIMEOUT)
                try:
                    banner = sock.recv(64).decode(errors="replace").strip()
                except OSError:
                    banner = ""
                tc.add("SSH service", banner.startswith("SSH-"),
                       f"SSH server found ({banner[:40]})" if banner.startswith("SSH-")
                       else f"port {tc.port} is open but did not answer like an SSH server")
    except OSError as e:
        reason = "connection refused" if isinstance(e, ConnectionRefusedError) else "no response (timed out or blocked)"
        tc.add("Reachability", False, f"{tc.host} is not reachable on port {tc.port}: {reason}")
        return tc

    if asset_type == "web":
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        try:
            r = requests.get(tc.target, timeout=8, verify=False, allow_redirects=True,
                             headers={"User-Agent": "ConfigShield (address check)"})
            tc.add("Web server", True, f"responded with HTTP {r.status_code}")
        except requests.RequestException as e:
            tc.add("Web server", False, f"port {tc.port} is open but no website answered ({type(e).__name__})")
    return tc
