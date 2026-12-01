"""System inspection commands for ConfigShield."""

from __future__ import annotations

import typer

from configshield.cli.display import (
    render_banner,
    render_error,
    render_key_value_table,
    render_status_panel,
)
from configshield.collectors.linux.system_collector import SystemCollector
from configshield.models.evidence import SystemEvidence

app = typer.Typer(
    help="Inspect host operating system and runtime environment details.",
    no_args_is_help=True,
)


@app.command("info")
def system_info() -> None:
    """Display collected host operating system and runtime environment information."""
    collector = SystemCollector()
    result = collector.collect()
    if not result.success:
        render_error(
            "Unable to collect system information.",
            detail="; ".join(result.errors) if result.errors else None,
        )
        raise typer.Exit(code=1)

    evidence = SystemEvidence.model_validate(result.data)
    privilege_label = (
        f"root (euid={evidence.effective_uid})"
        if evidence.is_privileged
        else (
            f"unprivileged (euid={evidence.effective_uid})"
            if evidence.effective_uid is not None
            else "standard user"
        )
    )
    rows = [
        ("Hostname", evidence.hostname),
        ("Operating System", evidence.os_name),
        ("Distribution", evidence.distribution),
        ("Distribution Version", evidence.distribution_version),
        ("Kernel Version", evidence.kernel_version),
        ("Architecture", evidence.architecture),
        ("Python Version", evidence.python_version),
        ("Execution User", evidence.execution_user),
        ("Privileges", privilege_label),
        ("Collected At (UTC)", evidence.collected_at.isoformat()),
    ]
    render_banner()
    render_key_value_table("System Information", rows)

    if result.limitations:
        render_status_panel(
            "Collection Notes",
            "\n".join(f"- {note}" for note in result.limitations),
            border_style="yellow",
        )
