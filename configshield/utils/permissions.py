"""POSIX user privilege and file permission inspection utilities."""

from __future__ import annotations

import getpass
import os
import stat
from pathlib import Path

from configshield.models.evidence import CollectionStatus, FilePermissionEvidence

try:
    import grp
    import pwd
except ImportError:  # pragma: no cover - non-POSIX platforms (e.g. Windows dev host)
    grp = None  # type: ignore[assignment]
    pwd = None  # type: ignore[assignment]


def get_effective_uid() -> int | None:
    """Return the effective UID on POSIX systems, or None if unsupported."""
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid):
        return int(geteuid())
    return None


def is_privileged_user() -> bool:
    """Return True when running with effective UID 0 (root)."""
    euid = get_effective_uid()
    return euid == 0 if euid is not None else False


def get_current_username() -> str:
    """Return the current execution username safely."""
    euid = get_effective_uid()
    if euid is not None and pwd is not None:
        try:
            return str(pwd.getpwuid(euid).pw_name)
        except KeyError:
            pass
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - defensive fallback
        return "unknown"


def _resolve_owner_name(uid: int) -> str | None:
    if pwd is None:
        return None
    try:
        return str(pwd.getpwuid(uid).pw_name)
    except KeyError:
        return None


def _resolve_group_name(gid: int) -> str | None:
    if grp is None:
        return None
    try:
        return str(grp.getgrgid(gid).gr_name)
    except KeyError:
        return None


def inspect_file_permissions(path: Path) -> FilePermissionEvidence:
    """Inspect existence, ownership, and POSIX permission bits without modifying the file."""
    path_str = path.as_posix()
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return FilePermissionEvidence(
            path=path_str,
            exists=False,
            readable=False,
            status=CollectionStatus.UNAVAILABLE,
            note="File does not exist.",
        )
    except PermissionError as exc:
        return FilePermissionEvidence(
            path=path_str,
            exists=True,
            readable=False,
            status=CollectionStatus.PERMISSION_DENIED,
            note=f"Permission denied calling stat(): {exc}",
        )
    except OSError as exc:
        return FilePermissionEvidence(
            path=path_str,
            exists=False,
            readable=False,
            status=CollectionStatus.ERROR,
            note=f"OS error inspecting file: {exc}",
        )

    mode = stat.S_IMODE(st.st_mode)
    owner_uid = int(st.st_uid)
    group_gid = int(st.st_gid)
    readable = os.access(path, os.R_OK)

    return FilePermissionEvidence(
        path=path_str,
        exists=True,
        readable=readable,
        owner_uid=owner_uid,
        owner_name=_resolve_owner_name(owner_uid),
        group_gid=group_gid,
        group_name=_resolve_group_name(group_gid),
        mode_octal=f"{mode:04o}",
        mode_int=mode,
        group_readable=bool(mode & stat.S_IRGRP),
        group_writable=bool(mode & stat.S_IWGRP),
        group_executable=bool(mode & stat.S_IXGRP),
        world_readable=bool(mode & stat.S_IROTH),
        world_writable=bool(mode & stat.S_IWOTH),
        world_executable=bool(mode & stat.S_IXOTH),
        status=CollectionStatus.COLLECTED,
    )
