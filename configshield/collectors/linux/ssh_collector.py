"""Linux SSH daemon configuration collector."""

from __future__ import annotations

import glob
import os
import shlex
from collections.abc import Callable
from pathlib import Path

from configshield.collectors.base import BaseCollector
from configshield.core.logger import get_logger
from configshield.models.asset import utc_now
from configshield.models.evidence import (
    CollectionStatus,
    CollectorResult,
    SSHEvidence,
    SSHSettingEvidence,
)
from configshield.utils.platform import CommandRunner, find_binary, is_linux, run_readonly_command

logger = get_logger("collectors.linux.ssh")

TARGET_SSH_SETTINGS: tuple[str, ...] = (
    "PermitRootLogin",
    "PasswordAuthentication",
    "PubkeyAuthentication",
    "PermitEmptyPasswords",
    "MaxAuthTries",
    "X11Forwarding",
)

_CANONICAL_SETTINGS: dict[str, str] = {name.lower(): name for name in TARGET_SSH_SETTINGS}


def _strip_ssh_comment(line: str) -> str:
    """Strip unquoted SSH config comments starting with '#'."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _tokenize_ssh_line(line: str) -> list[str]:
    """Split a stripped sshd_config line into directive and arguments safely."""
    cleaned = _strip_ssh_comment(line).strip()
    if not cleaned:
        return []
    try:
        tokens = shlex.split(cleaned)
    except ValueError:
        tokens = cleaned.split()
    if not tokens:
        return []
    # OpenSSH supports 'Keyword=Value' syntax as well as 'Keyword Value'.
    if "=" in tokens[0] and not tokens[0].startswith("="):
        key, rest = tokens[0].split("=", 1)
        tail = [rest, *tokens[1:]] if rest else tokens[1:]
        return [key, *tail]
    return tokens


class SSHCollector(BaseCollector):
    """Collect effective and configured OpenSSH server settings safely."""

    collector_name = "ssh_collector"
    evidence_source = "ssh_config"

    def __init__(
        self,
        *,
        config_path: Path = Path("/etc/ssh/sshd_config"),
        sshd_binary: str | None = None,
        command_runner: CommandRunner = run_readonly_command,
        binary_finder: Callable[[str], str | None] = find_binary,
        is_linux_fn: Callable[[], bool] = is_linux,
    ) -> None:
        self._config_path = config_path
        self._explicit_sshd_binary = sshd_binary
        self._run_command = command_runner
        self._find_binary = binary_finder
        self._is_linux = is_linux_fn

    def _run_sshd_t(self, sshd_bin: str) -> tuple[dict[str, str], list[str], bool]:
        """Execute ``sshd -T`` safely to obtain OpenSSH's effective server config."""
        limitations: list[str] = []
        requires_privilege = False

        base_cmd = [sshd_bin, "-T"]
        if self._config_path != Path("/etc/ssh/sshd_config"):
            base_cmd.extend(["-f", str(self._config_path)])

        result = self._run_command(base_cmd, 5.0)
        if not result.ok:
            combined = f"{result.stderr}\n{result.stdout}".lower()
            if "match" in combined and "-c" in combined:
                ctx_cmd = [*base_cmd, "-C", "user=root,host=localhost,addr=127.0.0.1"]
                result = self._run_command(ctx_cmd, 5.0)
                if result.ok:
                    limitations.append(
                        "sshd -T evaluated with default Match context "
                        "(user=root,host=localhost,addr=127.0.0.1)."
                    )

        if result.ok:
            parsed: dict[str, str] = {}
            for raw_line in result.stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    key, value = parts[0].lower(), parts[1].strip()
                    if key not in parsed:
                        parsed[key] = value
            return parsed, limitations, False

        if result.permission_denied or "could not load host key" in (result.stderr or "").lower():
            requires_privilege = True
            limitations.append(
                "sshd -T could not read host keys or privileged configuration "
                "(elevated privileges required)."
            )
        elif result.error:
            limitations.append(f"sshd -T unavailable: {result.error}")
        else:
            stderr_msg = result.stderr.strip() or f"exit code {result.returncode}"
            limitations.append(f"sshd -T exited with error: {stderr_msg}")

        return {}, limitations, requires_privilege

    def _parse_config_tree(self) -> dict[str, object]:
        """Recursively parse sshd_config and Include files while tracking Match blocks."""
        global_values: dict[str, list[str]] = {k: [] for k in _CANONICAL_SETTINGS}
        source_files: dict[str, list[str]] = {k: [] for k in _CANONICAL_SETTINGS}
        match_overrides: set[str] = set()
        unreadable_includes: list[str] = []
        visited: set[Path] = set()

        def _resolve_include_paths(pattern: str, include_base: Path) -> list[Path]:
            raw = Path(pattern)
            full_pattern = str(raw if raw.is_absolute() else include_base / raw)
            matches = sorted(glob.glob(full_pattern))
            return [Path(m) for m in matches if os.path.isfile(m)]

        def _walk(file_path: Path, in_match: bool, include_base: Path) -> None:
            try:
                resolved = file_path.resolve()
            except OSError:
                resolved = file_path
            if resolved in visited:
                return
            visited.add(resolved)

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except PermissionError:
                unreadable_includes.append(file_path.as_posix())
                return
            except OSError as exc:
                logger.debug("Error reading SSH config %s: %s", file_path, exc)
                return

            local_match = in_match
            for raw_line in content.splitlines():
                tokens = _tokenize_ssh_line(raw_line)
                if not tokens:
                    continue
                directive = tokens[0].lower()

                if directive == "match":
                    local_match = True
                    continue

                if directive == "include" and len(tokens) >= 2:
                    for pattern in tokens[1:]:
                        for inc_file in _resolve_include_paths(pattern, include_base):
                            _walk(inc_file, local_match, include_base)
                    continue

                if directive in _CANONICAL_SETTINGS and len(tokens) >= 2:
                    value = " ".join(tokens[1:])
                    if local_match:
                        match_overrides.add(directive)
                    else:
                        global_values[directive].append(value)
                        file_str = file_path.as_posix()
                        if file_str not in source_files[directive]:
                            source_files[directive].append(file_str)

        _walk(self._config_path, False, self._config_path.parent)
        return {
            "global_values": global_values,
            "source_files": source_files,
            "match_overrides": match_overrides,
            "unreadable_includes": unreadable_includes,
        }

    def collect(self) -> CollectorResult:
        """Collect effective SSH daemon settings and record any assessment limitations."""
        collected_at = utc_now()
        if not self._is_linux():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNSUPPORTED,
                success=False,
                collected_at=collected_at,
                limitations=["SSH configuration collector only supports Linux targets."],
            )

        sshd_bin = self._explicit_sshd_binary or self._find_binary("sshd")
        config_exists = self._config_path.exists()

        if not sshd_bin and not config_exists:
            evidence = SSHEvidence(
                sshd_installed=False,
                sshd_binary_path=None,
                config_path=self._config_path.as_posix(),
                config_exists=False,
                config_readable=False,
                used_sshd_t=False,
                settings={
                    name: SSHSettingEvidence(
                        setting=name,
                        status=CollectionStatus.UNAVAILABLE,
                        note="OpenSSH server is not installed.",
                    )
                    for name in TARGET_SSH_SETTINGS
                },
                limitations=["OpenSSH server (sshd) and sshd_config were not found."],
            )
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNAVAILABLE,
                success=False,
                collected_at=collected_at,
                limitations=evidence.limitations,
                data=evidence.model_dump(mode="json"),
            )

        limitations: list[str] = []
        requires_privilege = False
        sshd_t_values: dict[str, str] = {}
        used_sshd_t = False

        if sshd_bin:
            sshd_t_values, t_limitations, t_priv = self._run_sshd_t(sshd_bin)
            limitations.extend(t_limitations)
            requires_privilege = requires_privilege or t_priv
            used_sshd_t = bool(sshd_t_values)
        else:
            limitations.append(
                "sshd binary not found; effective runtime configuration unavailable."
            )

        config_readable = False
        parsed_tree: dict[str, object] = {
            "global_values": {k: [] for k in _CANONICAL_SETTINGS},
            "source_files": {k: [] for k in _CANONICAL_SETTINGS},
            "match_overrides": set(),
            "unreadable_includes": [],
        }

        if config_exists:
            if os.access(self._config_path, os.R_OK):
                config_readable = True
                parsed_tree = self._parse_config_tree()
            else:
                requires_privilege = True
                limitations.append(
                    f"Permission denied reading {self._config_path.as_posix()}."
                )

        unreadable_includes: list[str] = parsed_tree["unreadable_includes"]  # type: ignore[assignment]
        if unreadable_includes:
            requires_privilege = True
            limitations.append(
                "Unreadable SSH Include file(s): " + ", ".join(unreadable_includes)
            )

        global_values: dict[str, list[str]] = parsed_tree["global_values"]  # type: ignore[assignment]
        source_files: dict[str, list[str]] = parsed_tree["source_files"]  # type: ignore[assignment]
        match_overrides: set[str] = parsed_tree["match_overrides"]  # type: ignore[assignment]

        settings: dict[str, SSHSettingEvidence] = {}
        collected_count = 0

        for lower_key, canonical_name in _CANONICAL_SETTINGS.items():
            configured = global_values.get(lower_key, [])
            sources = source_files.get(lower_key, [])
            has_match = lower_key in match_overrides

            if used_sshd_t and lower_key in sshd_t_values:
                collected_count += 1
                settings[canonical_name] = SSHSettingEvidence(
                    setting=canonical_name,
                    effective_value=sshd_t_values[lower_key],
                    configured_values=configured,
                    source_files=sources,
                    method="sshd_T",
                    has_match_override=has_match,
                    status=CollectionStatus.COLLECTED,
                )
            elif (
                config_readable
                and not unreadable_includes
                and not has_match
                and configured
            ):
                collected_count += 1
                settings[canonical_name] = SSHSettingEvidence(
                    setting=canonical_name,
                    effective_value=configured[0],
                    configured_values=configured,
                    source_files=sources,
                    method="config_parse",
                    has_match_override=False,
                    status=CollectionStatus.COLLECTED,
                    note=(
                        "Established from static sshd_config/Include parsing "
                        "(sshd -T unavailable)."
                    ),
                )
            else:
                reason = "Effective setting could not be verified."
                if has_match and not used_sshd_t:
                    reason = (
                        "Conditional Match block present and sshd -T unavailable; "
                        "effective setting cannot be verified."
                    )
                elif unreadable_includes and not used_sshd_t:
                    reason = (
                        "Included configuration file(s) unreadable and sshd -T unavailable."
                    )
                elif config_readable and not configured and not used_sshd_t:
                    reason = (
                        "Directive not explicitly set in readable config and sshd -T unavailable "
                        "to confirm compiled default."
                    )
                elif not config_readable and not used_sshd_t:
                    reason = "SSH configuration is unreadable without elevated privileges."

                item_status = (
                    CollectionStatus.PERMISSION_DENIED
                    if requires_privilege and not config_readable
                    else CollectionStatus.UNAVAILABLE
                )
                settings[canonical_name] = SSHSettingEvidence(
                    setting=canonical_name,
                    effective_value=None,
                    configured_values=configured,
                    source_files=sources,
                    method="unavailable",
                    has_match_override=has_match,
                    status=item_status,
                    note=reason,
                )

        if collected_count == len(TARGET_SSH_SETTINGS):
            overall_status = CollectionStatus.PARTIAL if limitations else CollectionStatus.COLLECTED
            success = True
        elif collected_count > 0:
            overall_status = CollectionStatus.PARTIAL
            success = True
        elif requires_privilege:
            overall_status = CollectionStatus.PERMISSION_DENIED
            success = False
        else:
            overall_status = CollectionStatus.UNAVAILABLE
            success = False

        evidence = SSHEvidence(
            sshd_installed=bool(sshd_bin or config_exists),
            sshd_binary_path=sshd_bin,
            config_path=self._config_path.as_posix(),
            config_exists=config_exists,
            config_readable=config_readable,
            used_sshd_t=used_sshd_t,
            settings=settings,
            limitations=limitations,
        )

        return CollectorResult(
            collector_name=self.collector_name,
            evidence_source=self.evidence_source,
            status=overall_status,
            success=success,
            collected_at=collected_at,
            requires_privilege=requires_privilege,
            limitations=limitations,
            data=evidence.model_dump(mode="json"),
        )
