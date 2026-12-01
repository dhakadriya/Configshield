"""Linux user account, UID 0, login shell, and privileged group collector."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from configshield.collectors.base import BaseCollector
from configshield.core.logger import get_logger
from configshield.models.asset import utc_now
from configshield.models.evidence import (
    CollectionStatus,
    CollectorResult,
    UserAccountEvidence,
    UsersEvidence,
)
from configshield.utils.platform import is_linux

logger = get_logger("collectors.linux.users")

DEFAULT_NON_INTERACTIVE_SHELLS: frozenset[str] = frozenset(
    {
        "",
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/bin/sync",
        "/sbin/halt",
        "/sbin/shutdown",
    }
)

DEFAULT_PRIVILEGED_GROUPS: tuple[str, ...] = ("root", "sudo", "wheel", "adm", "admin")


class UserCollector(BaseCollector):
    """Collect local account and privilege metadata without reading password hashes."""

    collector_name = "user_collector"
    evidence_source = "users"

    def __init__(
        self,
        *,
        passwd_path: Path = Path("/etc/passwd"),
        group_path: Path = Path("/etc/group"),
        shells_path: Path = Path("/etc/shells"),
        privileged_groups: tuple[str, ...] = DEFAULT_PRIVILEGED_GROUPS,
        is_linux_fn: Callable[[], bool] = is_linux,
    ) -> None:
        self._passwd_path = passwd_path
        self._group_path = group_path
        self._shells_path = shells_path
        self._privileged_groups = privileged_groups
        self._is_linux = is_linux_fn

    def _load_valid_shells(self) -> set[str] | None:
        if not self._shells_path.exists():
            return None
        try:
            shells: set[str] = set()
            for raw in self._shells_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    shells.add(line)
            return shells
        except OSError:
            return None

    def _load_groups(self) -> tuple[dict[str, set[str]], dict[int, str], list[str]]:
        """Parse /etc/group for privileged group membership and GID mapping."""
        members_by_group: dict[str, set[str]] = {g: set() for g in self._privileged_groups}
        gid_to_priv_group: dict[int, str] = {}
        limitations: list[str] = []

        if not self._group_path.exists():
            limitations.append(f"Group database {self._group_path.as_posix()} not found.")
            return members_by_group, gid_to_priv_group, limitations

        try:
            content = self._group_path.read_text(encoding="utf-8", errors="replace")
        except PermissionError:
            limitations.append(f"Permission denied reading {self._group_path.as_posix()}.")
            return members_by_group, gid_to_priv_group, limitations
        except OSError as exc:
            limitations.append(f"Error reading {self._group_path.as_posix()}: {exc}")
            return members_by_group, gid_to_priv_group, limitations

        for raw in content.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            group_name = parts[0]
            if group_name not in members_by_group:
                continue
            try:
                gid = int(parts[2])
                gid_to_priv_group[gid] = group_name
            except ValueError:
                pass
            for member in parts[3].split(","):
                cleaned = member.strip()
                if cleaned:
                    members_by_group[group_name].add(cleaned)

        return members_by_group, gid_to_priv_group, limitations

    @staticmethod
    def _is_interactive_shell(shell: str, valid_shells: set[str] | None) -> bool:
        if shell in DEFAULT_NON_INTERACTIVE_SHELLS:
            return False
        if shell.endswith(("nologin", "/false")):
            return False
        if valid_shells is not None:
            return shell in valid_shells
        return True

    def collect(self) -> CollectorResult:
        """Collect non-secret local user account and privilege details."""
        collected_at = utc_now()
        if not self._is_linux():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNSUPPORTED,
                success=False,
                collected_at=collected_at,
                limitations=["User collector only supports Linux targets."],
            )

        if not self._passwd_path.exists():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNAVAILABLE,
                success=False,
                collected_at=collected_at,
                limitations=[f"Account database {self._passwd_path.as_posix()} not found."],
            )

        try:
            passwd_text = self._passwd_path.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.PERMISSION_DENIED,
                success=False,
                collected_at=collected_at,
                requires_privilege=True,
                errors=[str(exc)],
            )
        except OSError as exc:
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.ERROR,
                success=False,
                collected_at=collected_at,
                errors=[str(exc)],
            )

        valid_shells = self._load_valid_shells()
        members_by_group, gid_to_priv_group, group_limitations = self._load_groups()
        limitations: list[str] = list(group_limitations)

        accounts: list[UserAccountEvidence] = []
        uid_zero_accounts: list[str] = []
        unexpected_uid_zero: list[str] = []
        interactive_accounts: list[str] = []

        for raw in passwd_text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            username = parts[0]
            try:
                uid = int(parts[2])
                gid = int(parts[3])
            except ValueError:
                continue
            home_dir = parts[5]
            shell = parts[6]

            is_uid_zero = uid == 0
            interactive = self._is_interactive_shell(shell, valid_shells)

            user_priv_groups: list[str] = []
            for group_name, members in members_by_group.items():
                if username in members or gid_to_priv_group.get(gid) == group_name:
                    user_priv_groups.append(group_name)
                    members.add(username)

            if is_uid_zero:
                uid_zero_accounts.append(username)
                if username != "root":
                    unexpected_uid_zero.append(username)
            if interactive:
                interactive_accounts.append(username)

            accounts.append(
                UserAccountEvidence(
                    username=username,
                    uid=uid,
                    gid=gid,
                    home_dir=home_dir,
                    shell=shell,
                    has_interactive_shell=interactive,
                    is_uid_zero=is_uid_zero,
                    privileged_groups=sorted(set(user_priv_groups)),
                )
            )

        if unexpected_uid_zero:
            limitations.append(
                "Additional UID 0 account(s) detected; verify whether any are approved "
                "system-specific administrative aliases."
            )

        privileged_group_members = {
            group_name: sorted(members)
            for group_name, members in members_by_group.items()
            if members
        }

        evidence = UsersEvidence(
            total_accounts=len(accounts),
            uid_zero_accounts=uid_zero_accounts,
            unexpected_uid_zero_accounts=unexpected_uid_zero,
            interactive_accounts=interactive_accounts,
            privileged_group_members=privileged_group_members,
            accounts=accounts,
        )

        status = CollectionStatus.PARTIAL if group_limitations else CollectionStatus.COLLECTED
        return CollectorResult(
            collector_name=self.collector_name,
            evidence_source=self.evidence_source,
            status=status,
            success=True,
            collected_at=collected_at,
            limitations=limitations,
            data=evidence.model_dump(mode="json"),
        )
