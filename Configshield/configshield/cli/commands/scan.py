"""Security assessment scan commands for ConfigShield."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

import typer

from configshield.cli.display import render_error, render_not_implemented

app = typer.Typer(
    help="Run evidence-driven configuration security assessments.",
    no_args_is_help=True,
)


class ScanCategory(StrEnum):
    """Supported Linux assessment categories."""

    SSH = "ssh"
    USERS = "users"
    PERMISSIONS = "permissions"
    FIREWALL = "firewall"
    SERVICES = "services"


@app.command("linux")
def scan_linux(
    category: Annotated[
        ScanCategory | None,
        typer.Option(
            "--category",
            "-c",
            case_sensitive=False,
            help="Assess a specific Linux security category.",
        ),
    ] = None,
    run_all: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Run all supported Linux assessment categories.",
        ),
    ] = False,
) -> None:
    """Assess local Linux host configuration against YAML security policies."""
    if category is not None and run_all:
        render_error(
            "Invalid option combination: --category cannot be combined with --all.",
            detail="Specify either --category <name> or --all, or omit both for the default scan.",
        )
        raise typer.Exit(code=2)

    if category is not None:
        scope = f"category={category.value}"
    elif run_all:
        scope = "all"
    else:
        scope = "default"

    render_not_implemented(
        f"configshield scan linux ({scope})",
        "Milestones 2–4: Linux Collectors, Policy Engine, and Risk Scoring",
    )
    raise typer.Exit(code=2)
