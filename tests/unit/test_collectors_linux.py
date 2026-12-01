"""Unit tests for Linux evidence collectors using controlled fixtures and mocks."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace

from configshield.collectors.linux import (
    FirewallCollector,
    PermissionCollector,
    ServiceCollector,
    SSHCollector,
    SystemCollector,
    UserCollector,
)
from configshield.models.evidence import (
    CollectionStatus,
    FilePermissionEvidence,
    FirewallEvidence,
    PermissionsEvidence,
    ServicesEvidence,
    SSHEvidence,
    SystemEvidence,
    UsersEvidence,
)
from configshield.utils.permissions import inspect_file_permissions
from configshield.utils.platform import CommandResult

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def _cmd_ok(cmd: Sequence[str], stdout: str) -> CommandResult:
    return CommandResult(command=tuple(cmd), returncode=0, stdout=stdout, stderr="")


def _cmd_denied(cmd: Sequence[str], stderr: str = "Permission denied") -> CommandResult:
    return CommandResult(
        command=tuple(cmd),
        returncode=1,
        stdout="",
        stderr=stderr,
        permission_denied=True,
    )


def test_system_collector_reads_os_release_fixture() -> None:
    """SystemCollector parses /etc/os-release fixture and builds AssetInfo."""
    collector = SystemCollector(
        os_release_path=FIXTURES_DIR / "os-release-kali",
        hostname_fn=lambda: "kali-lab-01",
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.COLLECTED

    ev = SystemEvidence.model_validate(result.data)
    assert ev.hostname == "kali-lab-01"
    assert ev.distribution == "Kali GNU/Linux"
    assert ev.distribution_version == "2024.4"
    assert ev.distribution_id == "kali"

    asset = collector.collect_asset_info(importance_score=75)
    assert asset.asset_id == "linux:kali-lab-01"
    assert asset.importance_score == 75


def test_ssh_collector_uses_sshd_t_effective_configuration(tmp_path: Path) -> None:
    """SSHCollector prefers authoritative sshd -T output when available."""
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin yes\n", encoding="utf-8")

    def fake_runner(args: Sequence[str], timeout: float) -> CommandResult:
        _ = timeout
        assert "-T" in args
        return _cmd_ok(
            args,
            "\n".join(
                [
                    "permitrootlogin prohibit-password",
                    "passwordauthentication no",
                    "pubkeyauthentication yes",
                    "permitemptypasswords no",
                    "maxauthtries 3",
                    "x11forwarding no",
                ]
            ),
        )

    collector = SSHCollector(
        config_path=cfg,
        sshd_binary="/usr/sbin/sshd",
        command_runner=fake_runner,
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.COLLECTED

    ev = SSHEvidence.model_validate(result.data)
    assert ev.used_sshd_t is True
    assert ev.settings["PermitRootLogin"].effective_value == "prohibit-password"
    assert ev.settings["PermitRootLogin"].method == "sshd_T"
    assert ev.settings["MaxAuthTries"].effective_value == "3"


def test_ssh_collector_parses_includes_comments_and_match_safely(tmp_path: Path) -> None:
    """When sshd -T fails, static parser handles Includes, comments, and Match caution."""
    inc_dir = tmp_path / "sshd_config.d"
    inc_dir.mkdir()
    (inc_dir / "10-hardening.conf").write_text(
        "# Commented line\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n",
        encoding="utf-8",
    )
    (inc_dir / "20-override.conf").write_text(
        "PermitRootLogin yes\n"
        "Match User admin\n"
        "    X11Forwarding yes\n",
        encoding="utf-8",
    )
    main_cfg = tmp_path / "sshd_config"
    main_cfg.write_text(
        "# PermitRootLogin yes\n"
        "Include sshd_config.d/*.conf\n"
        "MaxAuthTries 4\n",
        encoding="utf-8",
    )

    def denied_runner(args: Sequence[str], timeout: float) -> CommandResult:
        _ = timeout
        return _cmd_denied(args, "Could not load host key: Permission denied")

    collector = SSHCollector(
        config_path=main_cfg,
        sshd_binary="/usr/sbin/sshd",
        command_runner=denied_runner,
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.PARTIAL
    assert result.requires_privilege is True

    ev = SSHEvidence.model_validate(result.data)
    assert ev.used_sshd_t is False
    # First directive wins in OpenSSH global config (10-hardening.conf before 20-override.conf)
    assert ev.settings["PermitRootLogin"].effective_value == "no"
    assert ev.settings["PermitRootLogin"].method == "config_parse"
    assert ev.settings["PasswordAuthentication"].effective_value == "no"
    assert ev.settings["MaxAuthTries"].effective_value == "4"
    # Match block directive must not be falsely treated as global PASS/FAIL
    assert ev.settings["X11Forwarding"].effective_value is None
    assert ev.settings["X11Forwarding"].has_match_override is True
    assert ev.settings["X11Forwarding"].status == CollectionStatus.UNAVAILABLE
    # Unspecified setting without sshd -T must not guess default
    assert ev.settings["PubkeyAuthentication"].effective_value is None
    assert ev.settings["PubkeyAuthentication"].status == CollectionStatus.UNAVAILABLE


def test_ssh_collector_when_not_installed(tmp_path: Path) -> None:
    """Missing sshd binary and config returns UNAVAILABLE and success=False."""
    collector = SSHCollector(
        config_path=tmp_path / "missing_sshd_config",
        sshd_binary=None,
        binary_finder=lambda _: None,
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is False
    assert result.status == CollectionStatus.UNAVAILABLE


def test_user_collector_identifies_uid0_interactive_and_privileged_groups() -> None:
    """UserCollector collects UID 0, interactive shells, and privileged groups cleanly."""
    collector = UserCollector(
        passwd_path=FIXTURES_DIR / "passwd.sample",
        group_path=FIXTURES_DIR / "group.sample",
        shells_path=FIXTURES_DIR / "shells.sample",
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.COLLECTED

    ev = UsersEvidence.model_validate(result.data)
    assert ev.total_accounts == 6
    assert ev.uid_zero_accounts == ["root", "backupadmin"]
    assert ev.unexpected_uid_zero_accounts == ["backupadmin"]
    assert set(ev.interactive_accounts) == {"root", "kali", "backupadmin"}
    assert "kali" in ev.privileged_group_members["sudo"]
    assert "kali" in ev.privileged_group_members["adm"]
    # Verify no password/hash field exists on account evidence
    for account in ev.accounts:
        assert "password" not in account.model_dump()


def test_permission_collector_handles_missing_and_denied_files(tmp_path: Path) -> None:
    """PermissionCollector distinguishes collected, missing, and permission-denied files."""
    sample_file = tmp_path / "sshd_config"
    sample_file.write_text("PermitRootLogin no\n", encoding="utf-8")
    real_ev = inspect_file_permissions(sample_file)
    assert real_ev.exists is True
    assert real_ev.mode_octal is not None

    fake_map = {
        "/etc/passwd": FilePermissionEvidence(
            path="/etc/passwd",
            exists=True,
            readable=True,
            owner_uid=0,
            group_gid=0,
            mode_octal="0644",
            mode_int=0o644,
            group_writable=False,
            world_writable=False,
            world_readable=True,
            status=CollectionStatus.COLLECTED,
        ),
        "/etc/shadow": FilePermissionEvidence(
            path="/etc/shadow",
            exists=True,
            readable=False,
            status=CollectionStatus.PERMISSION_DENIED,
            note="Permission denied",
        ),
        "/etc/ssh/sshd_config": FilePermissionEvidence(
            path="/etc/ssh/sshd_config",
            exists=False,
            readable=False,
            status=CollectionStatus.UNAVAILABLE,
            note="File does not exist.",
        ),
    }

    collector = PermissionCollector(
        target_files=[Path("/etc/passwd"), Path("/etc/shadow"), Path("/etc/ssh/sshd_config")],
        inspector=lambda p: fake_map[p.as_posix()],
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.PARTIAL
    assert result.requires_privilege is True

    ev = PermissionsEvidence.model_validate(result.data)
    assert ev.files["/etc/passwd"].mode_octal == "0644"
    assert ev.files["/etc/shadow"].status == CollectionStatus.PERMISSION_DENIED
    assert ev.files["/etc/ssh/sshd_config"].status == CollectionStatus.UNAVAILABLE


def test_firewall_collector_does_not_assume_unprotected_when_ufw_inactive() -> None:
    """Active nftables protects host even if ufw is inactive."""
    bins = {"ufw": "/usr/sbin/ufw", "nft": "/usr/sbin/nft", "iptables": "/usr/sbin/iptables"}

    def fake_runner(args: Sequence[str], timeout: float) -> CommandResult:
        _ = timeout
        tool = Path(args[0]).name
        if tool == "ufw":
            return _cmd_ok(args, "Status: inactive\n")
        if tool == "nft":
            return _cmd_ok(
                args,
                "table inet filter {\n"
                "  chain input {\n"
                "    type filter hook input priority 0; policy drop;\n"
                "    ct state established,related accept\n"
                "  }\n"
                "}\n",
            )
        return _cmd_ok(args, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n")

    collector = FirewallCollector(
        command_runner=fake_runner,
        binary_finder=lambda name: bins.get(name),
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.COLLECTED

    ev = FirewallEvidence.model_validate(result.data)
    assert ev.overall_state == "ACTIVE"
    assert ev.active_tools == ["nftables"]
    assert ev.tools["ufw"].active is False


def test_firewall_collector_returns_unable_to_assess_on_permission_denied() -> None:
    """Permission denied on firewall checks yields UNABLE_TO_ASSESS instead of INACTIVE."""
    bins = {"ufw": "/usr/sbin/ufw", "nft": "/usr/sbin/nft", "iptables": None}

    def fake_runner(args: Sequence[str], timeout: float) -> CommandResult:
        _ = timeout
        return _cmd_denied(args, "ERROR: You need to be root to run this script")

    collector = FirewallCollector(
        command_runner=fake_runner,
        binary_finder=lambda name: bins.get(name),
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is False
    assert result.status == CollectionStatus.PERMISSION_DENIED
    assert result.requires_privilege is True

    ev = FirewallEvidence.model_validate(result.data)
    assert ev.overall_state == "UNABLE_TO_ASSESS"


def test_service_collector_parses_systemd_and_handles_non_linux(tmp_path: Path) -> None:
    """ServiceCollector parses systemd units and rejects non-Linux cleanly."""
    systemd_dir = tmp_path / "systemd"
    systemd_dir.mkdir()

    def fake_runner(args: Sequence[str], timeout: float) -> CommandResult:
        _ = timeout
        if "list-units" in args:
            return _cmd_ok(
                args,
                "ssh.service loaded active running OpenBSD Secure Shell server\n"
                "ufw.service loaded active running Uncomplicated firewall\n",
            )
        if "list-unit-files" in args:
            return _cmd_ok(
                args,
                "ssh.service enabled enabled\n"
                "apache2.service enabled enabled\n",
            )
        return _cmd_ok(args, "")

    collector = ServiceCollector(
        command_runner=fake_runner,
        binary_finder=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None,
        systemd_dir=systemd_dir,
        is_linux_fn=lambda: True,
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.COLLECTED

    ev = ServicesEvidence.model_validate(result.data)
    assert ev.init_system == "systemd"
    assert ev.running_services == ["ssh", "ufw"]
    assert ev.enabled_services == ["apache2", "ssh"]
    assert ev.services["ssh"].enabled_state == "enabled"

    # Non-Linux check
    non_linux = ServiceCollector(is_linux_fn=lambda: False).collect()
    assert non_linux.success is False
    assert non_linux.status == CollectionStatus.UNSUPPORTED


def test_service_collector_psutil_fallback(tmp_path: Path) -> None:
    """ServiceCollector falls back to psutil when no init tool is available."""
    collector = ServiceCollector(
        binary_finder=lambda _: None,
        systemd_dir=tmp_path / "missing_systemd",
        is_linux_fn=lambda: True,
        process_iter_fn=lambda attrs: [
            SimpleNamespace(info={"name": "sshd"}),
            SimpleNamespace(info={"name": "python3"}),
        ],
    )
    result = collector.collect()
    assert result.success is True
    assert result.status == CollectionStatus.PARTIAL
    ev = ServicesEvidence.model_validate(result.data)
    assert ev.init_system == "process-only"
    assert ev.running_services == ["python3", "sshd"]
