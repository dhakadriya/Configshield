"""ConfigShield CLI application entry point."""

from __future__ import annotations

from typing import Annotated

import typer

from configshield import __app_name__, __description__, __version__
from configshield.cli.commands import policy, report, scan, system
from configshield.cli.display import render_error, render_version
from configshield.core.config import Settings
from configshield.core.exceptions import ConfigShieldError
from configshield.core.logger import configure_logging, get_logger

app = typer.Typer(
    name="configshield",
    help=f"{__app_name__} v{__version__} — {__description__}.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)

app.add_typer(system.app, name="system")
app.add_typer(scan.app, name="scan")
app.add_typer(policy.app, name="policy")
app.add_typer(report.app, name="report")


def _version_callback(show_version: bool) -> None:
    """Print application identity and version, then exit cleanly."""
    if show_version:
        render_version()
        raise typer.Exit(code=0)


@app.callback()
def cli_root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Display ConfigShield version information and exit.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Enable debug logging output.",
        ),
    ] = False,
) -> None:
    """ConfigShield — Evidence-driven Linux configuration risk assessment CLI."""
    _ = version
    try:
        settings = Settings.from_env()
        level = "DEBUG" if verbose else settings.log_level
        configure_logging(level=level, log_dir=settings.log_dir, log_to_file=False)
        get_logger("cli").debug("Initialized ConfigShield CLI (version=%s)", __version__)
    except ConfigShieldError as exc:
        render_error(exc.message, detail=exc.detail)
        raise typer.Exit(code=1) from exc


def main() -> None:
    """Console script entry point registered in pyproject.toml."""
    app()


if __name__ == "__main__":
    main()
