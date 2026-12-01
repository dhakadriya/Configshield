"""Security policy management and validation commands for ConfigShield."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from configshield.cli.display import render_error, render_not_implemented

app = typer.Typer(
    help="Inspect and validate YAML security policy rules.",
    no_args_is_help=True,
)


@app.command("list")
def policy_list(
    policy_dir: Annotated[
        Path | None,
        typer.Option(
            "--policy-dir",
            help="Optional directory containing YAML policy files.",
        ),
    ] = None,
) -> None:
    """List available YAML security policies."""
    _ = policy_dir
    render_not_implemented(
        "configshield policy list",
        "Milestone 3: YAML Policy Loader",
    )
    raise typer.Exit(code=2)


@app.command("show")
def policy_show(
    rule_id: Annotated[
        str,
        typer.Argument(
            help="Rule identifier to display (for example: LINUX-SSH-001).",
        ),
    ],
) -> None:
    """Display full details for a single security policy rule."""
    normalized_id = rule_id.strip()
    if not normalized_id:
        render_error("Rule ID cannot be empty.")
        raise typer.Exit(code=2)

    render_not_implemented(
        f"configshield policy show {normalized_id}",
        "Milestone 3: YAML Policy Loader",
    )
    raise typer.Exit(code=2)


@app.command("validate")
def policy_validate(
    policy_dir: Annotated[
        Path | None,
        typer.Option(
            "--policy-dir",
            help="Optional directory containing YAML policy files to validate.",
        ),
    ] = None,
) -> None:
    """Validate YAML policy files against the ConfigShield rule schema."""
    _ = policy_dir
    render_not_implemented(
        "configshield policy validate",
        "Milestone 3: YAML Policy Validator",
    )
    raise typer.Exit(code=2)
