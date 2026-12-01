# ConfigShield

**An Evidence-Driven Infrastructure Configuration Risk and Drift Management Platform**

ConfigShield CLI (`v0.1.0`) is a modular, evidence-driven security configuration assessment utility for Linux systems (targeting Kali Linux and Ubuntu Linux). It separates evidence collection, YAML policy evaluation, finding generation, risk scoring, and reporting so the core assessment engine can also power future backend services and dashboards.

## Current Milestone Status

**Milestone 1 (CLI Skeleton & Project Foundation)** is implemented:
- Modular package structure (`configshield/core`, `cli`, `collectors`, `engine`, `models`, `reporting`, `utils`)
- Dependency and packaging configuration (`pyproject.toml`)
- Typer CLI entry point (`configshield`) with `--version`, `--help`, and structured command groups (`system`, `scan`, `policy`, `report`)
- Rich terminal display components and structured logging/exception foundations

> Note: Linux evidence collectors, YAML policy evaluation, risk scoring, and report generation are scheduled for Milestones 2–5. Commands depending on unimplemented stages fail cleanly without generating mock findings or simulated scan results.

## Installation (Kali Linux / Ubuntu Linux)

Ensure Python 3.11 or newer is installed:

```bash
python3 --version
```

Create and activate a clean Python virtual environment, then install ConfigShield in editable mode with development dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Usage (Milestone 1)

```bash
# Show top-level help
configshield --help

# Show application version and identity
configshield --version

# Inspect subcommand interfaces
configshield system --help
configshield scan --help
configshield policy --help
configshield report --help
```

## Running Tests

```bash
pytest
```

## Security Design Principles

- Read-only assessment by default (no automatic remediation or config modification).
- No arbitrary shell execution (`shell=False`) or unvalidated command construction.
- No collection or logging of passwords, hashes, or secret credentials.
- Unavailable evidence is reported explicitly rather than treated as `PASS`.
