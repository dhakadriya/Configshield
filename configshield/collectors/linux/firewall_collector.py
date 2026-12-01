"""Linux firewall status and rule collector (UFW, nftables, iptables)."""

from __future__ import annotations

from collections.abc import Callable

from configshield.collectors.base import BaseCollector
from configshield.models.asset import utc_now
from configshield.models.evidence import (
    CollectionStatus,
    CollectorResult,
    FirewallEvidence,
    FirewallToolStatus,
)
from configshield.utils.platform import CommandRunner, find_binary, is_linux, run_readonly_command


class FirewallCollector(BaseCollector):
    """Collect status and rule summaries from UFW, nftables, and iptables."""

    collector_name = "firewall_collector"
    evidence_source = "firewall"

    def __init__(
        self,
        *,
        command_runner: CommandRunner = run_readonly_command,
        binary_finder: Callable[[str], str | None] = find_binary,
        is_linux_fn: Callable[[], bool] = is_linux,
    ) -> None:
        self._run_command = command_runner
        self._find_binary = binary_finder
        self._is_linux = is_linux_fn

    def _collect_ufw(self) -> tuple[FirewallToolStatus, bool]:
        ufw_bin = self._find_binary("ufw")
        if not ufw_bin:
            return FirewallToolStatus(tool="ufw", installed=False, note="ufw not installed."), False

        result = self._run_command([ufw_bin, "status", "verbose"], 5.0)
        if result.permission_denied:
            return (
                FirewallToolStatus(
                    tool="ufw",
                    installed=True,
                    active=None,
                    status=CollectionStatus.PERMISSION_DENIED,
                    note="ufw status requires elevated privileges.",
                ),
                True,
            )
        if not result.ok:
            return (
                FirewallToolStatus(
                    tool="ufw",
                    installed=True,
                    active=None,
                    status=CollectionStatus.ERROR,
                    note=result.stderr.strip() or result.error or "ufw execution failed.",
                ),
                False,
            )

        active: bool | None = None
        default_in: str | None = None
        default_out: str | None = None
        rules: list[str] = []

        in_rules_table = False
        for raw in result.stdout.splitlines():
            line = raw.strip()
            lowered = line.lower()
            if lowered.startswith("status:"):
                state = lowered.split(":", 1)[1].strip()
                if state == "active":
                    active = True
                elif state == "inactive":
                    active = False
            elif lowered.startswith("default:"):
                # Example: Default: deny (incoming), allow (outgoing), disabled (routed)
                for part in line.split(":", 1)[1].split(","):
                    part_clean = part.strip()
                    if "(incoming)" in part_clean.lower():
                        default_in = part_clean
                    elif "(outgoing)" in part_clean.lower():
                        default_out = part_clean
            elif line.startswith("--"):
                in_rules_table = True
            elif in_rules_table and line:
                rules.append(line)

        if active is None:
            return (
                FirewallToolStatus(
                    tool="ufw",
                    installed=True,
                    active=None,
                    status=CollectionStatus.UNAVAILABLE,
                    note="Unable to parse UFW status output.",
                ),
                False,
            )

        return (
            FirewallToolStatus(
                tool="ufw",
                installed=True,
                active=active,
                status=CollectionStatus.COLLECTED,
                default_incoming=default_in,
                default_outgoing=default_out,
                rules_summary=rules[:25],
                raw_rule_count=len(rules),
            ),
            False,
        )

    def _collect_nftables(self) -> tuple[FirewallToolStatus, bool]:
        nft_bin = self._find_binary("nft")
        if not nft_bin:
            return (
                FirewallToolStatus(tool="nftables", installed=False, note="nft not installed."),
                False,
            )

        result = self._run_command([nft_bin, "list", "ruleset"], 5.0)
        if result.permission_denied:
            return (
                FirewallToolStatus(
                    tool="nftables",
                    installed=True,
                    active=None,
                    status=CollectionStatus.PERMISSION_DENIED,
                    note="nft list ruleset requires elevated privileges.",
                ),
                True,
            )
        if not result.ok:
            return (
                FirewallToolStatus(
                    tool="nftables",
                    installed=True,
                    active=None,
                    status=CollectionStatus.ERROR,
                    note=result.stderr.strip() or result.error or "nft execution failed.",
                ),
                False,
            )

        tables: list[str] = []
        rule_lines: list[str] = []
        has_chain = False
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("table "):
                tables.append(line.rstrip("{").strip())
            elif line.startswith("chain "):
                has_chain = True
            elif line not in {"{", "}"} and not line.startswith("type "):
                rule_lines.append(line)

        active = bool(tables and (has_chain or rule_lines))
        return (
            FirewallToolStatus(
                tool="nftables",
                installed=True,
                active=active,
                status=CollectionStatus.COLLECTED,
                rules_summary=(tables + rule_lines)[:25],
                raw_rule_count=len(rule_lines),
            ),
            False,
        )

    def _collect_iptables(self) -> tuple[FirewallToolStatus, bool]:
        ipt_bin = self._find_binary("iptables")
        if not ipt_bin:
            return (
                FirewallToolStatus(
                    tool="iptables", installed=False, note="iptables not installed."
                ),
                False,
            )

        result = self._run_command([ipt_bin, "-S"], 5.0)
        if result.permission_denied:
            return (
                FirewallToolStatus(
                    tool="iptables",
                    installed=True,
                    active=None,
                    status=CollectionStatus.PERMISSION_DENIED,
                    note="iptables -S requires elevated privileges.",
                ),
                True,
            )
        if not result.ok:
            return (
                FirewallToolStatus(
                    tool="iptables",
                    installed=True,
                    active=None,
                    status=CollectionStatus.ERROR,
                    note=result.stderr.strip() or result.error or "iptables execution failed.",
                ),
                False,
            )

        policies: list[str] = []
        rules: list[str] = []
        non_accept_policy = False
        default_in: str | None = None
        default_out: str | None = None

        for raw in result.stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("-P "):
                policies.append(line)
                parts = line.split()
                if len(parts) >= 3:
                    chain, policy = parts[1].upper(), parts[2].upper()
                    if chain == "INPUT":
                        default_in = policy
                    elif chain == "OUTPUT":
                        default_out = policy
                    if policy in {"DROP", "REJECT"}:
                        non_accept_policy = True
            elif line.startswith("-A "):
                rules.append(line)

        active = bool(rules or non_accept_policy)
        return (
            FirewallToolStatus(
                tool="iptables",
                installed=True,
                active=active,
                status=CollectionStatus.COLLECTED,
                default_incoming=default_in,
                default_outgoing=default_out,
                rules_summary=(policies + rules)[:25],
                raw_rule_count=len(rules),
            ),
            False,
        )

    def collect(self) -> CollectorResult:
        """Inspect UFW, nftables, and iptables without concluding unprotected on UFW alone."""
        collected_at = utc_now()
        if not self._is_linux():
            return CollectorResult(
                collector_name=self.collector_name,
                evidence_source=self.evidence_source,
                status=CollectionStatus.UNSUPPORTED,
                success=False,
                collected_at=collected_at,
                limitations=["Firewall collector only supports Linux targets."],
            )

        ufw_status, ufw_priv = self._collect_ufw()
        nft_status, nft_priv = self._collect_nftables()
        ipt_status, ipt_priv = self._collect_iptables()

        tools = {
            "ufw": ufw_status,
            "nftables": nft_status,
            "iptables": ipt_status,
        }
        requires_privilege = ufw_priv or nft_priv or ipt_priv
        limitations: list[str] = []

        installed_tools = [t for t in tools.values() if t.installed]
        active_tools = [t.tool for t in installed_tools if t.active is True]
        unverified_tools = [t for t in installed_tools if t.active is None]

        for t in tools.values():
            if t.installed and t.note:
                limitations.append(t.note)

        if not installed_tools:
            limitations.append("No supported firewall management tools (ufw, nft, iptables) found.")

        if active_tools:
            overall_state = "ACTIVE"
            status = CollectionStatus.PARTIAL if unverified_tools else CollectionStatus.COLLECTED
            success = True
        elif unverified_tools:
            overall_state = "UNABLE_TO_ASSESS"
            status = (
                CollectionStatus.PERMISSION_DENIED
                if requires_privilege
                else CollectionStatus.UNAVAILABLE
            )
            success = False
        else:
            overall_state = "INACTIVE"
            status = CollectionStatus.COLLECTED
            success = True

        evidence = FirewallEvidence(
            overall_state=overall_state,
            active_tools=active_tools,
            tools=tools,
        )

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
