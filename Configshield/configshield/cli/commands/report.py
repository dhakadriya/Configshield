"""Assessment report viewing and export commands for ConfigShield."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from configshield.cli.display import render_not_implemented

app = typer.Typer(
    help="View and export assessment reports.",
    no_args_is_help=True,
)


class ReportFormat(StrEnum):
    """Supported report export formats."""

    JSON = "json"


@app.command("latest")
def report_latest() -> None:
    """Display the most recent saved assessment report."""
    render_not_implemented(
        "configshield report latest",
        "Milestone 5: Terminal & JSON Reporting Engine",
    )
    raise typer.Exit(code=2)


@app.command("export")
def report_export(
    report_format: Annotated[
        ReportFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output report format.",
        ),
    ] = ReportFormat.JSON,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Destination file path for the exported report.",
        ),
    ] = None,
) -> None:
    """Export an assessment report in a machine-readable format."""
    target = str(output) if output is not None else "default report path"
    render_not_implemented(
        f"configshield report export --format {report_format.value} ({target})",
        "Milestone 5: JSON Reporting Engine",
    )
    raise typer.Exit(code=2)
