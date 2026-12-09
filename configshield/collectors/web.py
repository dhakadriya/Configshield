"""Website configuration collector: HTTP headers, HTTPS redirect, TLS, certificate, cookies,
exposed sensitive files. Only ordinary GET requests and TLS handshakes are made."""
from __future__ import annotations

import os
import re
import socket
import ssl
import warnings
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import requests

from .. import __version__
from .base import Collection, CollectorError

UA = {"User-Agent": f"ConfigShield/{__version__} (authorized configuration assessment)"}
SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]
SENSITIVE_PATHS = ["/.git/HEAD", "/.env", "/server-status", "/.DS_Store", "/phpinfo.php"]
SENSITIVE_MARKERS = {"/.git/HEAD": r"^ref: refs/", "/.env": r"^[A-Z_]+=", "/server-status": r"Apache Server Status",
                     "/.DS_Store": r"Bud1", "/phpinfo.php": r"phpinfo\(\)|PHP Version"}
TIMEOUT = 10


def _fmt_headers(r: requests.Response) -> str:
    lines = [f"HTTP {r.status_code} {r.reason}  ({r.url})"]
    lines += [f"{k}: {v}" for k, v in r.headers.items()]
    return "\n".join(lines)


def _set_cookies(r: requests.Response) -> list[str]:
    try:
        return r.raw.headers.getlist("Set-Cookie")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        v = r.headers.get("Set-Cookie")
        return [v] if v else []


def _tls_probe(host: str, port: int, c: Collection) -> None:
    src = f"tls:{host}:{port}"
    log = []
    # 1) normal, verified handshake
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                c.set("web.tls.version", tls.version(), src)
                c.set("web.cert.valid", True, src)
                cert = tls.getpeercert()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (not_after - datetime.now(timezone.utc)).days
                c.set("web.cert.days_left", days, src)
                log.append(f"handshake ok: {tls.version()} cipher={tls.cipher()[0]}")
                log.append(f"certificate subject={dict(x[0] for x in cert.get('subject', []))} notAfter={cert['notAfter']}")
    except ssl.SSLCertVerificationError as e:
        c.set("web.cert.valid", False, src)
        log.append(f"certificate verification FAILED: {e.verify_message}")
        # still learn version + expiry without verification
        try:
            ctx = ssl._create_unverified_context()  # noqa: S323 - evidence gathering only
            with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    c.set("web.tls.version", tls.version(), src)
                    der = tls.getpeercert(binary_form=True)
            from cryptography import x509
            cert = x509.load_der_x509_certificate(der)
            na = cert.not_valid_after_utc
            c.set("web.cert.days_left", (na - datetime.now(timezone.utc)).days, src)
            log.append(f"unverified handshake: version={c.facts.get('web.tls.version')} notAfter={na.isoformat()}")
        except Exception as e2:  # noqa: BLE001
            log.append(f"unverified handshake failed: {e2}")
    except (OSError, ssl.SSLError) as e:
        log.append(f"TLS handshake failed: {e}")
        for k in ("web.tls.version", "web.cert.valid", "web.cert.days_left"):
            c.missing(k, f"TLS handshake to {host}:{port} failed", src)

    # 2) does the server still accept TLS 1.0 / 1.1?
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():  # deprecated on purpose: we are testing for them
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                c.set("web.tls.legacy_accepted", True, src)
                log.append(f"legacy protocol ACCEPTED: {tls.version()}")
    except (ssl.SSLError, OSError, ValueError) as e:
        if "web.tls.version" in c.facts:
            c.set("web.tls.legacy_accepted", False, src)
            log.append(f"legacy TLS 1.0/1.1 refused ({type(e).__name__})")
    c.add_evidence(src, "\n".join(log), ok=bool(log))


def collect(asset) -> Collection:
    c = Collection()
    target = asset.target if "://" in asset.target else f"https://{asset.target}"
    u = urlparse(target)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise CollectorError(f"not a valid website URL: {asset.target}")
    s = requests.Session()
    s.headers.update(UA)

    # main page
    try:
        r = s.get(target, timeout=TIMEOUT, allow_redirects=True, verify=False)
    except requests.RequestException as e:
        raise CollectorError(f"could not reach {target}: {e}") from e
    src = f"http:GET {target}"
    chain = " -> ".join([f"{h.status_code} {h.url}" for h in r.history] + [f"{r.status_code} {r.url}"])
    c.add_evidence(src, f"redirect chain: {chain}\n\n{_fmt_headers(r)}")
    final = urlparse(r.url)
    https = final.scheme == "https"
    c.set("web.reachable", True, src)
    c.set("web.status_code", r.status_code, src)
    c.set("web.https_enabled", https, src)

    h = {k.lower(): v for k, v in r.headers.items()}
    for name in SECURITY_HEADERS:
        c.set(f"web.header.{name}", h.get(name), src)
    csp = h.get("content-security-policy", "") or ""
    c.set("web.clickjacking_protected", bool(h.get("x-frame-options")) or "frame-ancestors" in csp, src)
    m = re.search(r"max-age=(\d+)", h.get("strict-transport-security", "") or "")
    c.set("web.hsts_max_age", int(m.group(1)) if m else 0, src)
    server = h.get("server", "")
    c.set("web.server_header", server or None, src)
    c.set("web.server_version_disclosed", bool(re.search(r"\d", server)), src)
    c.set("web.x_powered_by", h.get("x-powered-by"), src)

    cookies = _set_cookies(r)
    insecure, no_samesite = [], []
    for ck in cookies:
        name = ck.split("=", 1)[0].strip()
        low = ck.lower()
        missing = []
        if https and not re.search(r";\s*secure\b", low):
            missing.append("Secure")
        if not re.search(r";\s*httponly\b", low):
            missing.append("HttpOnly")
        if missing:
            insecure.append(f"{name} (missing {', '.join(missing)})")
        if "samesite" not in low:
            no_samesite.append(name)
    c.set("web.cookies.count", len(cookies), src)
    c.set("web.cookies.insecure", insecure, src)
    c.set("web.cookies.no_samesite", no_samesite, src)

    # HTTP -> HTTPS redirect
    # browsers fall back to port 80 when https:// is omitted, so that is what must redirect
    # (CONFIGSHIELD_HTTP_PORT lets the test lab use another port)
    http_port = int(os.environ.get("CONFIGSHIELD_HTTP_PORT", "80"))
    http_host = final.hostname if http_port == 80 else f"{final.hostname}:{http_port}"
    http_url = urlunparse(("http", http_host, "/", "", "", "")) if https else r.url
    hsrc = f"http:GET {http_url}"
    try:
        hr = s.get(http_url, timeout=TIMEOUT, allow_redirects=False)
        loc = hr.headers.get("Location", "")
        if hr.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
            state = "redirect"
        else:
            state = "plaintext_served"
        c.add_evidence(hsrc, _fmt_headers(hr))
    except requests.RequestException as e:
        state = "no_http"
        c.add_evidence(hsrc, f"plain HTTP not reachable ({type(e).__name__}): port 80 closed", ok=True)
    c.set("web.http_to_https", state, hsrc)

    # TLS
    if https:
        _tls_probe(final.hostname, final.port or 443, c)
    else:
        for k in ("web.tls.version", "web.tls.legacy_accepted", "web.cert.valid", "web.cert.days_left"):
            c.missing(k, "site is not served over HTTPS", src)

    # sensitive files that should never be public
    exposed, log = [], []
    base = f"{final.scheme}://{final.netloc}"
    for path in SENSITIVE_PATHS:
        try:
            pr = s.get(base + path, timeout=TIMEOUT, allow_redirects=False, verify=False)
            body = pr.text[:2000] if pr.status_code == 200 else ""
            hit = pr.status_code == 200 and re.search(SENSITIVE_MARKERS[path], body, re.M)
            log.append(f"GET {path} -> {pr.status_code}{'  EXPOSED' if hit else ''}")
            if hit:
                exposed.append(path)
        except requests.RequestException as e:
            log.append(f"GET {path} -> error {type(e).__name__}")
    psrc = f"http:sensitive-paths {base}"
    c.add_evidence(psrc, "\n".join(log))
    c.set("web.exposed_files", exposed, psrc)
    return c


try:  # silence the warning for verify=False; certificate validity is checked separately above
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:  # noqa: BLE001
    pass
