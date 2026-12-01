"""Linux sensitive configuration file permission collector."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from configshield.collectors.base import BaseCollector
from configshield.models.asset import utc_now
from configshield.models.evidence import (
    CollectionStatus,
    CollectorResult,
    FilePermissionEvidence,
    PermissionsEvidence,
)
from configshield.utils.permissions import inspect_file_permissions
from configshield.utils.platform import is_linux

DEFAULT_SENSITIVE_FILES: tuple[Path, ...] = (
    Path("/etc/passwd"),
    Path("/etc/shadow"),
    Path("/etc/group"),
    Path("/etc/ssh/sshd_config"),
)


class PermissionCollector(BaseCollector):
    """Collect ownership and POSIX permission modes for sensitive system files."""

    collector_name = "permission_collector"
    evidence_source = "file_permissions"

    def __init__(
        self,
        *,
        target_files: Sequence[Path] = DEFAULT_SENSITIVE_FILES,
        inspector: Callable[[Path], FilePermissionEvidence] = inspect_file_permissions,
        is_linux_fn: Callable[[], bool] = is_linux,
    ) -> None:
        self._target_files = tuple(target_files)
        self._inspector = inspector
        self._is_linux = is_linux_fn

    def collect(self) -> CollectorResult:
        """Inspect target files without altering any file metadata or permissions."""
        collected_at = utc_now()
        if not self._is_linux():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNSUPPORTED,
                success=False,
                collected_at=collected_at,
                limitations=["File permission collector only supports Linux targets."],
            )

        files: dict[str, FilePermissionEvidence] = {}
        limitations: list[str] = []
        requires_privilege = False
        collected_count = 0

        for file_path in self._target_files:
            info = self._inspector(file_path)
            files[info.path] = info
            if info.status == CollectionStatus.COLLECTED:
                collected_count += 1
            elif info.status == CollectionStatus.PERMISSION_DENIED:
                requires_privilege = True
                limitations.append(f"Permission denied inspecting {info.path}.")
            elif info.status == CollectionStatus.UNAVAILABLE:
                limitations.append(f"Target file not found: {info.path}.")
            elif info.note:
                limitations.append(f"{info.path}: {info.note}")

        evidence = PermissionsEvidence(files=files)

        if collected_count == len(self._target_files):
            status = CollectionStatus.COLLECTED
            success = True
        elif collected_count > 0:
            status = CollectionStatus.PARTIAL
            success = True
        elif requires_privilege:
            status = CollectionStatus.PERMISSION_DENIED
            success = False
        else:
            status = CollectionStatus.UNAVAILABLE
            success = False

        return CollectorResult(
            collector_name=self.collector_name,
            evidence_source=self.evidence_source,
            status=status,
            success=success,
            collected_at=collected_at,
            requires_privilege=requires_privilege,
            limitations=limitations,
            data=evidence.model_dump(mode="json"),
        )
