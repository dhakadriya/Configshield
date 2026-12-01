"""System inspection commands for ConfigShield."""

from __future__ import annotations

import typer

from configshield.cli.display import render_not_implemented

app = typer.Typer(
    help="Inspect host operating system and runtime environment details.",
    no_args_is_help=True,
)


@app.command("info")
def system_info() -> None:
    """Display collected Linux host and runtime environment information."""
    render_not_implemented(
        "configshield system info",
        "Milestone 2: Linux System Collector",
    )
    raise typer.Exit(code=2)
