"""Command-line interface for Victor."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

import typer
from rich.console import Console
from rich.table import Table

from victor import __version__

app = typer.Typer(
    name="victor",
    help="Victor the Cleaner — audit, reconcile, generate, and safely deploy BIND9 + ISC DHCP.",
    no_args_is_help=True,
)
console = Console()


@dataclass(frozen=True)
class ToolCheck:
    """Result of checking availability of a local CLI dependency."""

    name: str
    required: bool
    path: str | None
    version: str | None = None

    @property
    def ok(self) -> bool:
        """Return True if the tool is available on PATH."""
        return self.path is not None


def check_local_tools() -> list[ToolCheck]:
    """Inspect local workstation tools required by Victor."""
    specs = [
        ("git", True, ["--version"]),
        ("ssh", True, ["-V"]),
        ("docker", False, ["--version"]),
        ("nmap", False, ["--version"]),
    ]
    results: list[ToolCheck] = []
    for name, required, version_args in specs:
        found = shutil.which(name)
        version: str | None = None
        if found is not None:
            proc = subprocess.run(
                [found, *version_args],
                capture_output=True,
                text=True,
                check=False,
            )
            raw = (proc.stdout or proc.stderr).strip().splitlines()
            if raw:
                version = raw[0]
        results.append(ToolCheck(name=name, required=required, path=found, version=version))
    return results


@app.command()
def version() -> None:
    """Show the installed Victor version."""
    console.print(f"victor {__version__}")


@app.command()
def doctor() -> None:
    """Check local tool dependencies for running Victor workflows."""
    checks = check_local_tools()
    table = Table(title="Victor Environment Check")
    table.add_column("Tool", style="bold")
    table.add_column("Role")
    table.add_column("Status")
    table.add_column("Details")

    missing_required = False
    for item in checks:
        role = "Required" if item.required else "Optional"
        if item.ok:
            status = "[green]OK[/green]"
            details = item.version or item.path or ""
        elif item.required:
            status = "[red]MISSING[/red]"
            details = "Install and ensure it is on PATH"
            missing_required = True
        else:
            status = "[yellow]NOT FOUND[/yellow]"
            details = "Needed only for Docker validation or active scanning"
        table.add_row(item.name, role, status, details)

    console.print(table)
    if missing_required:
        raise typer.Exit(code=1)
