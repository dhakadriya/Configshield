"""Unit tests for the ConfigShield Milestone 1 CLI interface and Rich display."""

from __future__ import annotations

from io import StringIO

import pytest
from rich.console import Console
from typer.testing import CliRunner

from configshield import __app_name__, __version__
from configshield.cli.display import (
    render_banner,
    render_error,
    render_key_value_table,
    render_status_panel,
)
from configshield.main import app

runner = CliRunner()


def test_cli_help_displays_all_command_groups() -> None:
    """Top-level --help displays product info and required subcommands."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for expected in (__app_name__, f"v{__version__}", "system", "scan", "policy", "report"):
        assert expected in result.stdout


def test_cli_version_flag() -> None:
    """--version prints application identity and exits with code 0."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __app_name__ in result.stdout
    assert __version__ in result.stdout


@pytest.mark.parametrize(
    ("args", "expected_subcommands"),
    [
        (["system", "--help"], ["info"]),
        (["scan", "--help"], ["linux"]),
        (["policy", "--help"], ["list", "show", "validate"]),
        (["report", "--help"], ["latest", "export"]),
    ],
)
def test_subcommand_help_pages(args: list[str], expected_subcommands: list[str]) -> None:
    """Each command group exposes its expected subcommands in --help."""
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    for name in expected_subcommands:
        assert name in result.stdout


def test_scan_linux_argument_validation() -> None:
    """scan linux rejects invalid categories and conflicting flags."""
    invalid_cat = runner.invoke(app, ["scan", "linux", "--category", "nonexistent"])
    assert invalid_cat.exit_code != 0

    conflicting = runner.invoke(app, ["scan", "linux", "--category", "ssh", "--all"])
    assert conflicting.exit_code == 2


def test_report_export_format_validation() -> None:
    """report export rejects unsupported formats."""
    result = runner.invoke(app, ["report", "export", "--format", "xml"])
    assert result.exit_code != 0


def test_policy_show_rejects_blank_rule_id() -> None:
    """policy show rejects an empty or whitespace-only rule ID."""
    result = runner.invoke(app, ["policy", "show", "   "])
    assert result.exit_code == 2


def test_system_info_returns_real_host_metadata() -> None:
    """system info invokes SystemCollector and renders real host metadata."""
    result = runner.invoke(app, ["system", "info"])
    assert result.exit_code == 0
    assert "System Information" in result.stdout
    assert "Hostname" in result.stdout
    assert "Kernel Version" in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "linux"],
        ["scan", "linux", "--category", "ssh"],
        ["scan", "linux", "--all"],
        ["policy", "list"],
        ["policy", "show", "LINUX-SSH-001"],
        ["policy", "validate"],
        ["report", "latest"],
        ["report", "export", "--format", "json", "--output", "reports/assessment.json"],
    ],
)
def test_pending_commands_fail_honestly_without_mock_results(args: list[str]) -> None:
    """Commands awaiting Milestones 2-5 exit non-zero and do not emit fake findings."""
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    raw_output = (result.stdout + (result.stderr or "")).replace("│", " ")
    combined_output = " ".join(raw_output.split())
    assert "Component Pending" in combined_output
    assert "No mock or placeholder results" in combined_output


def test_rich_display_helpers_render_cleanly() -> None:
    """Rich display primitives render cleanly to a Console buffer."""
    buffer = StringIO()
    test_console = Console(file=buffer, force_terminal=False, width=100)

    render_banner(test_console)
    render_status_panel("Scan Status", "Ready", target_console=test_console)
    render_error("Sample error", detail="Sample detail", target_console=test_console)
    render_key_value_table(
        "Target Info",
        [("Hostname", "kali-vm"), ("OS", "Kali GNU/Linux")],
        target_console=test_console,
    )

    output = buffer.getvalue()
    assert __app_name__ in output
    assert "Scan Status" in output
    assert "Sample error" in output
    assert "kali-vm" in output
