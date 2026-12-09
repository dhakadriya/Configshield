"""Tiny local test website for ConfigShield demos and tests (no Docker needed).

    python lab/labsite.py vulnerable --port 8443 --tls     # weak headers, exposed .git, insecure cookie
    python lab/labsite.py hardened   --port 9443 --tls     # all web checks should pass (except trusted cert)

With --tls a self-signed certificate is generated, so WEB-TLS-004 (trusted certificate) fails by design.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROFILES = {
    "vulnerable": {
        "headers": {"Server": "Apache/2.4.29 (Ubuntu)", "X-Powered-By": "PHP/7.2.24"},
        "cookies": ["PHPSESSID=abc123; Path=/"],
        "files": {"/.git/HEAD": "ref: refs/heads/main\n", "/.env": "DB_PASSWORD=supersecret\n"},
    },
    "hardened": {
        "headers": {
            "Server": "nginx",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        },
        "cookies": ["session=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"],
        "files": {},
    },
}


def make_handler(profile: dict):
    class H(BaseHTTPRequestHandler):
        server_version = "lab"
        sys_version = ""

        def version_string(self):  # use the profile's Server header instead of Python's
            return profile["headers"].get("Server", "lab")

        def do_GET(self):  # noqa: N802
            if self.path in profile["files"]:
                body, ctype, code = profile["files"][self.path].encode(), "text/plain", 200
            elif self.path in ("/", "/index.html"):
                body, ctype, code = b"<h1>ConfigShield lab site</h1>", "text/html", 200
            else:
                body, ctype, code = b"not found", "text/plain", 404
            self.send_response(code)
            for k, v in profile["headers"].items():
                if k != "Server":
                    self.send_header(k, v)
            for c in profile["cookies"]:
                self.send_header("Set-Cookie", c)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    return H


def make_ca(directory: str | None = None) -> dict:
    """A private lab certificate authority. Point SSL_CERT_FILE at ca['cert'] to make the hardened site trusted."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ConfigShield Lab CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256()))
    d = Path(directory or tempfile.mkdtemp())
    (d / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {"cert": str(d / "ca.pem"), "key": key, "obj": cert}


def self_signed(host: str = "127.0.0.1", ca: dict | None = None, days: int = 20) -> tuple[str, str]:
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
               .not_valid_after(now + dt.timedelta(days=days))
               .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]), False))
    if ca:  # signed by the lab CA -> trusted when SSL_CERT_FILE points at the CA
        builder = builder.issuer_name(ca["obj"].subject).add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca["key"].public_key()), False)
        cert = builder.sign(ca["key"], hashes.SHA256())
    else:
        cert = builder.issuer_name(name).sign(key, hashes.SHA256())
    d = Path(tempfile.mkdtemp())
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    return str(d / "c.pem"), str(d / "k.pem")


def serve(profile: str, port: int, tls: bool, background: bool = False, legacy_tls: bool = False,
          ca: dict | None = None, cert_days: int = 20) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(PROFILES[profile]))
    if tls:
        cert, key = self_signed(ca=ca, days=cert_days)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if legacy_tls:  # deliberately weak: still accepts TLS 1.0 / 1.1
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    if background:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
    else:
        print(f"{profile} lab site on {'https' if tls else 'http'}://127.0.0.1:{port}  (Ctrl+C to stop)")
        httpd.serve_forever()
    return httpd


def serve_redirect(port: int, https_port: int, background: bool = True) -> ThreadingHTTPServer:
    """Plain-HTTP listener that only redirects to HTTPS (what a hardened site's port 80 does)."""
    class R(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(301)
            self.send_header("Location", f"https://127.0.0.1:{https_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", port), R)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("profile", choices=PROFILES)
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--legacy-tls", action="store_true", help="also accept TLS 1.0/1.1 (vulnerable profile)")
    a = p.parse_args()
    serve(a.profile, a.port, a.tls, legacy_tls=a.legacy_tls)
