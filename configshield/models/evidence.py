"""Structured evidence domain models for ConfigShield collectors."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from configshield.models.asset import utc_now


class CollectionStatus(StrEnum):
    """Outcome state for an evidence collector or individual evidence item."""

    COLLECTED = "COLLECTED"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class SystemEvidence(BaseModel):
    """Collected host operating system and execution context evidence."""

    hostname: str
    os_name: str
    distribution: str
    distribution_version: str
    distribution_id: str | None = None
    kernel_version: str
    architecture: str
    python_version: str
    execution_user: str
    effective_uid: int | None = None
    is_privileged: bool = False
    collected_at: datetime = Field(default_factory=utc_now)


class SSHSettingEvidence(BaseModel):
    """Effective and configured values for a single SSH server directive."""

    setting: str
    effective_value: str | None = None
    configured_values: list[str] = Field(default_factory=list)
    source_files: list[str] = Field(default_factory=list)
    method: str = Field(
        default="unavailable",
        description="Resolution method: 'sshd_T', 'config_parse', or 'unavailable'.",
    )
    has_match_override: bool = False
    status: CollectionStatus = CollectionStatus.UNAVAILABLE
    note: str | None = None


class SSHEvidence(BaseModel):
    """Collected SSH daemon installation and configuration evidence."""

    sshd_installed: bool = False
    sshd_binary_path: str | None = None
    service_active: bool | None = None
    config_path: str = "/etc/ssh/sshd_config"
    config_exists: bool = False
    config_readable: bool = False
    used_sshd_t: bool = False
    settings: dict[str, SSHSettingEvidence] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class UserAccountEvidence(BaseModel):
    """Non-secret metadata for a local user account."""

    username: str
    uid: int
    gid: int
    home_dir: str
    shell: str
    has_interactive_shell: bool
    is_uid_zero: bool
    privileged_groups: list[str] = Field(default_factory=list)


class UsersEvidence(BaseModel):
    """Collected local user, UID 0, shell, and privileged group evidence."""

    total_accounts: int = 0
    uid_zero_accounts: list[str] = Field(default_factory=list)
    unexpected_uid_zero_accounts: list[str] = Field(default_factory=list)
    interactive_accounts: list[str] = Field(default_factory=list)
    privileged_group_members: dict[str, list[str]] = Field(default_factory=dict)
    accounts: list[UserAccountEvidence] = Field(default_factory=list)


class FilePermissionEvidence(BaseModel):
    """Ownership and POSIX permission metadata for a sensitive file."""

    path: str
    exists: bool = False
    readable: bool = False
    owner_uid: int | None = None
    owner_name: str | None = None
    group_gid: int | None = None
    group_name: str | None = None
    mode_octal: str | None = None
    mode_int: int | None = None
    group_readable: bool | None = None
    group_writable: bool | None = None
    group_executable: bool | None = None
    world_readable: bool | None = None
    world_writable: bool | None = None
    world_executable: bool | None = None
    status: CollectionStatus = CollectionStatus.UNAVAILABLE
    note: str | None = None


class PermissionsEvidence(BaseModel):
    """Collected permission evidence across sensitive Linux configuration files."""

    files: dict[str, FilePermissionEvidence] = Field(default_factory=dict)


class FirewallToolStatus(BaseModel):
    """Status and rule summary for a single Linux firewall management tool."""

    tool: str
    installed: bool = False
    active: bool | None = None
    status: CollectionStatus = CollectionStatus.UNAVAILABLE
    default_incoming: str | None = None
    default_outgoing: str | None = None
    rules_summary: list[str] = Field(default_factory=list)
    raw_rule_count: int | None = None
    note: str | None = None


class FirewallEvidence(BaseModel):
    """Aggregated Linux firewall inspection evidence."""

    overall_state: str = Field(
        default="UNABLE_TO_ASSESS",
        description="ACTIVE, INACTIVE, or UNABLE_TO_ASSESS.",
    )
    active_tools: list[str] = Field(default_factory=list)
    tools: dict[str, FirewallToolStatus] = Field(default_factory=dict)


class ServiceEntry(BaseModel):
    """State metadata for a discovered Linux service."""

    name: str
    active_state: str | None = None
    sub_state: str | None = None
    enabled_state: str | None = None
    source: str = Field(default="systemctl", description="systemctl, service, or psutil")


class ServicesEvidence(BaseModel):
    """Collected Linux service and daemon inventory."""

    init_system: str | None = None
    running_services: list[str] = Field(default_factory=list)
    enabled_services: list[str] = Field(default_factory=list)
    services: dict[str, ServiceEntry] = Field(default_factory=dict)


class CollectorResult(BaseModel):
    """Standard envelope returned by every ConfigShield evidence collector."""

    collector_name: str
    evidence_source: str
    status: CollectionStatus
    success: bool
    collected_at: datetime = Field(default_factory=utc_now)
    requires_privilege: bool = False
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
