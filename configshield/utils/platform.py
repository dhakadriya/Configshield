"""Platform detection, /etc/os-release parsing, and safe command execution helpers."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from configshield.core.logger import get_logger

logger = get_logger("utils.platform")

DEFAULT_SBIN_DIRS: tuple[str, ...] = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Structured result from executing a predefined read-only system binary."""

    command: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False
    permission_denied: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Return True when the command completed cleanly with exit code 0."""
        return (
            not self.timed_out
            and not self.not_found
            and not self.permission_denied
            and self.error is None
            and self.returncode == 0
        )


CommandRunner = Callable[[Sequence[str], float], CommandResult]


def is_linux() -> bool:
    """Return True if the current operating system kernel is Linux."""
    return platform.system().lower() == "linux"


def find_binary(name: str, extra_dirs: tuple[str, ...] = DEFAULT_SBIN_DIRS) -> str | None:
    """Locate an executable safely via PATH and standard Linux admin directories."""
    if not name or os.path.sep in name or "/" in name:
        candidate = Path(name)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None

    found = shutil.which(name)
    if found:
        return found

    for directory in extra_dirs:
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def is_permission_error_text(text: str) -> bool:
    """Detect common Linux CLI permission-denied messages."""
    lowered = text.lower()
    markers = (
        "permission denied",
        "operation not permitted",
        "you need to be root",
        "must be root",
        "not authorized",
        "access denied",
        "authentication is required",
        "interactive authentication required",
    )
    return any(marker in lowered for marker in markers)


def run_readonly_command(args: Sequence[str], timeout: float = 5.0) -> CommandResult:
    """Execute a predefined read-only command safely with ``shell=False``.

    Never executes through a shell and validates that arguments are non-empty strings.
    """
    if not args or any(not isinstance(part, str) or part == "" for part in args):
        return CommandResult(
            command=tuple(str(part) for part in args),
            returncode=None,
            stdout="",
            stderr="",
            error="Invalid empty command argument.",
        )

    cmd_tuple = tuple(args)
    try:
        completed = subprocess.run(
            list(cmd_tuple),
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined_err = (completed.stderr or "") + "\n" + (completed.stdout or "")
        perm_denied = completed.returncode != 0 and is_permission_error_text(combined_err)
        return CommandResult(
            command=cmd_tuple,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            permission_denied=perm_denied,
        )
    except FileNotFoundError:
        return CommandResult(
            command=cmd_tuple,
            returncode=None,
            stdout="",
            stderr="",
            not_found=True,
            error=f"Command not found: {cmd_tuple[0]}",
        )
    except PermissionError as exc:
        return CommandResult(
            command=cmd_tuple,
            returncode=None,
            stdout="",
            stderr=str(exc),
            permission_denied=True,
            error=str(exc),
        )
    except subprocess.TimeoutExpired:
        logger.warning("Read-only command timed out after %.1fs: %s", timeout, cmd_tuple[0])
        return CommandResult(
            command=cmd_tuple,
            returncode=None,
            stdout="",
            stderr="",
            timed_out=True,
            error=f"Command timed out after {timeout:.1f}s",
        )
    except OSError as exc:
        return CommandResult(
            command=cmd_tuple,
            returncode=None,
            stdout="",
            stderr=str(exc),
            error=str(exc),
        )


def read_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    """Parse ``/etc/os-release`` key-value pairs safely without shell evaluation."""
    if not path.exists():
        return {}

    result: dict[str, str] = {}
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.debug("Unable to read %s: %s", path, exc)
        return {}

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key:
            result[key] = value
    return result
