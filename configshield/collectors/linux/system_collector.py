"""Linux system and execution context evidence collector."""

from __future__ import annotations

import platform
import socket
from collections.abc import Callable
from pathlib import Path

from configshield.collectors.base import BaseCollector
from configshield.core.logger import get_logger
from configshield.models.asset import AssetCriticality, AssetInfo, AssetType, utc_now
from configshield.models.evidence import CollectionStatus, CollectorResult, SystemEvidence
from configshield.utils.permissions import (
    get_current_username,
    get_effective_uid,
    is_privileged_user,
)
from configshield.utils.platform import read_os_release

logger = get_logger("collectors.linux.system")


class SystemCollector(BaseCollector):
    """Collect real operating system, distribution, kernel, and privilege context."""

    collector_name = "system_collector"
    evidence_source = "system_info"

    def __init__(
        self,
        *,
        os_release_path: Path = Path("/etc/os-release"),
        hostname_fn: Callable[[], str] = socket.gethostname,
    ) -> None:
        self._os_release_path = os_release_path
        self._hostname_fn = hostname_fn

    def collect_system_evidence(self) -> tuple[SystemEvidence, list[str]]:
        """Collect structured host metadata and any collection limitations."""
        limitations: list[str] = []
        os_name = platform.system() or "Unknown"
        hostname = self._hostname_fn() or platform.node() or "unknown"
        kernel_version = platform.release() or "unknown"
        architecture = platform.machine() or "unknown"
        python_version = platform.python_version()
        execution_user = get_current_username()
        effective_uid = get_effective_uid()
        privileged = is_privileged_user()

        distribution = os_name
        distribution_version = platform.version() or "unknown"
        distribution_id: str | None = None

        if os_name.lower() == "linux" or self._os_release_path.exists():
            os_release = read_os_release(self._os_release_path)
            if os_release:
                distribution = (
                    os_release.get("NAME")
                    or os_release.get("PRETTY_NAME")
                    or os_name
                )
                distribution_version = (
                    os_release.get("VERSION_ID")
                    or os_release.get("VERSION")
                    or os_release.get("BUILD_ID")
                    or "unknown"
                )
                distribution_id = os_release.get("ID")
            else:
                limitations.append(
                    f"Unable to read distribution metadata from {self._os_release_path}."
                )
        else:
            limitations.append(
                f"Host OS is '{os_name}'; Linux distribution metadata is not applicable."
            )

        evidence = SystemEvidence(
            hostname=hostname,
            os_name=os_name,
            distribution=distribution,
            distribution_version=distribution_version,
            distribution_id=distribution_id,
            kernel_version=kernel_version,
            architecture=architecture,
            python_version=python_version,
            execution_user=execution_user,
            effective_uid=effective_uid,
            is_privileged=privileged,
            collected_at=utc_now(),
        )
        return evidence, limitations

    def collect_asset_info(
        self,
        *,
        importance_score: int = 50,
        criticality: AssetCriticality = AssetCriticality.MEDIUM,
    ) -> AssetInfo:
        """Build an AssetInfo model from live system evidence."""
        evidence, _ = self.collect_system_evidence()
        return AssetInfo(
            asset_id=f"linux:{evidence.hostname}",
            asset_type=AssetType.LINUX,
            hostname=evidence.hostname,
            os_name=evidence.os_name,
            distribution=evidence.distribution,
            distribution_version=evidence.distribution_version,
            distribution_id=evidence.distribution_id,
            kernel_version=evidence.kernel_version,
            architecture=evidence.architecture,
            python_version=evidence.python_version,
            execution_user=evidence.execution_user,
            effective_uid=evidence.effective_uid,
            is_privileged=evidence.is_privileged,
            criticality=criticality,
            importance_score=importance_score,
            collected_at=evidence.collected_at,
        )

    def collect(self) -> CollectorResult:
        """Return a standardized CollectorResult containing SystemEvidence."""
        try:
            evidence, limitations = self.collect_system_evidence()
            status = CollectionStatus.PARTIAL if limitations else CollectionStatus.COLLECTED
            logger.debug(
                "Collected system info for host %s (%s)",
                evidence.hostname,
                evidence.os_name,
            )
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=status,
                success=True,
                collected_at=evidence.collected_at,
                limitations=limitations,
                data=evidence.model_dump(mode="json"),
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            logger.exception("Unexpected error collecting system information")
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.ERROR,
                success=False,
                collected_at=utc_now(),
                errors=[str(exc)],
            )
