import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab"))


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own config + SQLite database."""
    monkeypatch.setenv("CONFIGSHIELD_HOME", str(tmp_path / "home"))
    from configshield import models
    from configshield.policies import load_rules
    models.reset_engine()
    load_rules.cache_clear()
    yield
    models.reset_engine()


@pytest.fixture(scope="session")
def lab_sites():
    """A vulnerable and a hardened HTTPS site on random local ports."""
    import labsite
    vuln_port, hard_port = free_port(), free_port()
    s1 = labsite.serve("vulnerable", vuln_port, tls=True, background=True)
    s2 = labsite.serve("hardened", hard_port, tls=True, background=True)
    yield {"vulnerable": f"https://127.0.0.1:{vuln_port}", "hardened": f"https://127.0.0.1:{hard_port}"}
    s1.shutdown()
    s2.shutdown()
