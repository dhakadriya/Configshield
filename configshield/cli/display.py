"""Rich terminal display helpers for the ConfigShield CLI."""

from __future__ import annotations

from collections.abc import Iterable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from configshield import __app_name__, __description__, __version__

console = Console()
err_console = Console(stderr=True)

SEVERITY_STYLES: dict[str, str] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
    "INFORMATIONAL": "dim white",
}

STATUS_STYLES: dict[str, str] = {
    "PASS": "bold green",
    "FAIL": "bold red",
    "UNABLE_TO_ASSESS": "bold yellow",
    "NOT_APPLICABLE": "dim",
    "ERROR": "bold magenta",
}


def render_banner(target_console: Console | None = None) -> None:
    """Render the ConfigShield application header panel."""
    out = target_console or console
    header_text = Text()
    header_text.append(f"{__app_name__}", style="bold cyan")
    header_text.append(f" v{__version__}\n", style="bold white")
    header_text.append(__description__, style="dim")
    out.print(Panel(header_text, border_style="cyan", expand=False))


def render_version(target_console: Console | None = None) -> None:
    """Render application name, version, and description."""
    out = target_console or console
    render_banner(out)


def render_status_panel(
    title: str,
    message: str,
    *,
    border_style: str = "cyan",
    target_console: Console | None = None,
) -> None:
    """Render a concise status panel."""
    out = target_console or console
    out.print(Panel(message, title=title, border_style=border_style, expand=False))


def render_error(
    message: str,
    *,
    detail: str | None = None,
    target_console: Console | None = None,
) -> None:
    """Render a structured error panel to stderr by default."""
    out = target_console or err_console
    body = Text(message, style="bold red")
    if detail:
        body.append(f"\n{detail}", style="dim")
    out.print(Panel(body, title="Error", border_style="red", expand=False))


def render_not_implemented(
    command_name: str,
    backing_component: str,
    *,
    target_console: Console | None = None,
) -> None:
    """Report clearly when a CLI command's backing engine milestone is not yet built."""
    out = target_console or err_console
    body = Text()
    body.append(f"Command '{command_name}' interface is active.\n", style="bold yellow")
    body.append(
        f"Backing component ({backing_component}) is not yet implemented in this milestone. "
        "No mock or placeholder results will be generated.",
        style="white",
    )
    out.print(Panel(body, title="Component Pending", border_style="yellow", expand=False))


def render_key_value_table(
    title: str,
    rows: Iterable[tuple[str, str]],
    *,
    key_header: str = "Property",
    value_header: str = "Value",
    target_console: Console | None = None,
) -> None:
    """Render a clean two-column key/value Rich table."""
    out = target_console or console
    table = Table(title=title, show_header=True, header_style="bold cyan", border_style="dim")
    table.add_column(key_header, style="bold white", no_wrap=True)
    table.add_column(value_header, style="white")
    for key, value in rows:
        table.add_row(key, value)
    out.print(table)
