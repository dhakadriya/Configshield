"""Linux running and enabled service collector."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import psutil

from configshield.collectors.base import BaseCollector
from configshield.models.asset import utc_now
from configshield.models.evidence import (
    CollectionStatus,
    CollectorResult,
    ServiceEntry,
    ServicesEvidence,
)
from configshield.utils.platform import CommandRunner, find_binary, is_linux, run_readonly_command


def _normalize_service_name(unit_name: str) -> str:
    """Strip '.service' suffix for consistent cross-init service matching."""
    cleaned = unit_name.strip()
    if cleaned.endswith(".service"):
        return cleaned[: -len(".service")]
    return cleaned


class ServiceCollector(BaseCollector):
    """Collect running and enabled Linux services via systemd or safe fallbacks."""

    collector_name = "service_collector"
    evidence_source = "services"

    def __init__(
        self,
        *,
        command_runner: CommandRunner = run_readonly_command,
        binary_finder: Callable[[str], str | None] = find_binary,
        systemd_dir: Path = Path("/run/systemd/system"),
        is_linux_fn: Callable[[], bool] = is_linux,
        process_iter_fn: Callable[..., object] = psutil.process_iter,
    ) -> None:
        self._run_command = command_runner
        self._find_binary = binary_finder
        self._systemd_dir = systemd_dir
        self._is_linux = is_linux_fn
        self._process_iter = process_iter_fn

    def collect(self) -> CollectorResult:
        """Collect running and enabled services without auto-flagging benign services."""
        collected_at = utc_now()
        if not self._is_linux():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNSUPPORTED,
                success=False,
                collected_at=collected_at,
                limitations=["Service collector only supports Linux targets."],
            )

        services: dict[str, ServiceEntry] = {}
        running_services: set[str] = set()
        enabled_services: set[str] = set()
        limitations: list[str] = []
        init_system: str | None = None

        systemctl_bin = self._find_binary("systemctl")
        systemd_running = self._systemd_dir.exists()

        if systemctl_bin and systemd_running:
            init_system = "systemd"
            running_res = self._run_command(
                [
                    systemctl_bin,
                    "list-units",
                    "--type=service",
                    "--state=running",
                    "--no-pager",
                    "--no-legend",
                    "--plain",
                ],
                5.0,
            )
            if running_res.ok:
                for raw in running_res.stdout.splitlines():
                    parts = raw.split()
                    if not parts:
                        continue
                    name = _normalize_service_name(parts[0])
                    active_state = parts[2] if len(parts) > 2 else "active"
                    sub_state = parts[3] if len(parts) > 3 else "running"
                    running_services.add(name)
                    services[name] = ServiceEntry(
                        name=name,
                        active_state=active_state,
                        sub_state=sub_state,
                        source="systemctl",
                    )
            else:
                limitations.append(
                    running_res.stderr.strip()
                    or running_res.error
                    or "Unable to list running systemd units."
                )

            enabled_res = self._run_command(
                [
                    systemctl_bin,
                    "list-unit-files",
                    "--type=service",
                    "--state=enabled",
                    "--no-pager",
                    "--no-legend",
                    "--plain",
                ],
                5.0,
            )
            if enabled_res.ok:
                for raw in enabled_res.stdout.splitlines():
                    parts = raw.split()
                    if not parts:
                        continue
                    name = _normalize_service_name(parts[0])
                    enabled_state = parts[1] if len(parts) > 1 else "enabled"
                    enabled_services.add(name)
                    if name in services:
                        services[name].enabled_state = enabled_state
                    else:
                        services[name] = ServiceEntry(
                            name=name,
                            enabled_state=enabled_state,
                            source="systemctl",
                        )
            else:
                limitations.append(
                    enabled_res.stderr.strip()
                    or enabled_res.error
                    or "Unable to list enabled systemd unit files."
                )

            if running_res.ok or enabled_res.ok:
                evidence = ServicesEvidence(
                    init_system=init_system,
                    running_services=sorted(running_services),
                    enabled_services=sorted(enabled_services),
                    services=services,
                )
                status = CollectionStatus.PARTIAL if limitations else CollectionStatus.COLLECTED
                return CollectorResult(
                    collector_name=self.collector_name,
                    evidence_source=self.evidence_source,
                    status=status,
                    success=True,
                    collected_at=collected_at,
                    limitations=limitations,
                    data=evidence.model_dump(mode="json"),
                )

        # Fallback: SysV `service --status-all` when systemd is not active
        service_bin = self._find_binary("service")
        if service_bin:
            init_system = "sysvinit"
            svc_res = self._run_command([service_bin, "--status-all"], 5.0)
            combined_out = (svc_res.stdout or "") + "\n" + (svc_res.stderr or "")
            if svc_res.ok or "[" in combined_out:
                for raw in combined_out.splitlines():
                    line = raw.strip()
                    if line.startswith("[ + ]"):
                        name = _normalize_service_name(line[5:].strip())
                        if name:
                            running_services.add(name)
                            services[name] = ServiceEntry(
                                name=name,
                                active_state="active",
                                sub_state="running",
                                source="service",
                            )
                limitations.append(
                    "Systemd inactive; running services collected via 'service --status-all' "
                    "(enabled boot status unavailable)."
                )
                evidence = ServicesEvidence(
                    init_system=init_system,
                    running_services=sorted(running_services),
                    enabled_services=[],
                    services=services,
                )
                return CollectorResult(
                    collector_name=self.collector_name,
                    evidence_source=self.evidence_source,
                    status=CollectionStatus.PARTIAL,
                    success=True,
                    collected_at=collected_at,
                    limitations=limitations,
                    data=evidence.model_dump(mode="json"),
                )

        # Final fallback: process inventory via psutil (cannot determine enabled unit files)
        try:
            for proc in self._process_iter(["name"]):  # type: ignore[operator]
                proc_name = proc.info.get("name")
                if proc_name:
                    name = _normalize_service_name(str(proc_name))
                    running_services.add(name)
                    services.setdefault(
                        name,
                        ServiceEntry(
                            name=name,
                            active_state="running",
                            sub_state="process",
                            source="psutil",
                        ),
                    )
            limitations.append(
                "No active init manager (systemd/sysv) accessible; fell back to psutil process "
                "inventory (enabled boot services unavailable)."
            )
            evidence = ServicesEvidence(
                init_system="process-only",
                running_services=sorted(running_services),
                enabled_services=[],
                services=services,
            )
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.PARTIAL,
                success=True,
                collected_at=collected_at,
                limitations=limitations,
                data=evidence.model_dump(mode="json"),
            )
        except Exception as exc:
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.ERROR,
                success=False,
                collected_at=collected_at,
                limitations=limitations,
                errors=[str(exc)],
            )
