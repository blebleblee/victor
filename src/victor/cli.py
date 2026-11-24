"""Command-line interface for Victor."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from victor import __version__
from victor.config import load_config, render_example_config
from victor.pull import pull_snapshots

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


@app.command()
def init(
    target_dir: Annotated[
        Path,
        typer.Argument(help="Directory in which to initialize a Victor workspace."),
    ] = Path("."),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing victor.yaml and example config."),
    ] = False,
) -> None:
    """Initialize workspace directories and a SLES 15 victor.yaml config template."""
    root = target_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)

    for folder in ("snapshots", "inventory", "generated"):
        folder_path = root / folder
        folder_path.mkdir(parents=True, exist_ok=True)
        gitkeep = folder_path / ".gitkeep"
        if not gitkeep.exists():
            gitkeep.touch()

    example_content = render_example_config()
    example_path = root / "victor.example.yaml"
    example_path.write_text(example_content, encoding="utf-8")

    config_path = root / "victor.yaml"
    if config_path.exists() and not force:
        console.print(
            f"[yellow]Kept existing[/yellow] {config_path} "
            f"(updated {example_path}; pass --force to overwrite)."
        )
    else:
        config_path.write_text(example_content, encoding="utf-8")
        console.print(f"[green]Initialized[/green] Victor workspace at {root}")
        console.print(f"Edit [bold]{config_path}[/bold] with your server hosts and domains.")


@app.command()
def pull(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    server: Annotated[
        str | None,
        typer.Option("--server", "-s", help="Pull from a single named server instead of all."),
    ] = None,
    no_freeze: Annotated[
        bool,
        typer.Option("--no-freeze", help="Skip rndc freeze/thaw around BIND9 zone pulls."),
    ] = False,
    commit: Annotated[
        bool,
        typer.Option("--commit", help="Stage and commit the pulled snapshot to Git."),
    ] = False,
) -> None:
    """Pull BIND9, ISC DHCP, and neighbor state from servers over SSH."""
    cfg_path = config.resolve()
    try:
        cfg = load_config(cfg_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if server is not None and server not in cfg.servers:
        available = ", ".join(sorted(cfg.servers))
        console.print(f"[red]Unknown server '{server}'.[/red] Configured: {available}")
        raise typer.Exit(code=1)

    manifest = pull_snapshots(
        cfg,
        base_dir=cfg_path.parent,
        server_filter=server,
        freeze_ddns=not no_freeze,
    )

    table = Table(title=f"Pull Snapshot {manifest.snapshot_id}")
    table.add_column("Server", style="bold")
    table.add_column("Role")
    table.add_column("Files")
    table.add_column("Frozen Zones")
    table.add_column("Warnings")

    for name, snap in manifest.servers.items():
        table.add_row(
            name,
            snap.role,
            str(len(snap.files)),
            ", ".join(snap.frozen_zones) if snap.frozen_zones else "-",
            str(len(snap.warnings)),
        )
    console.print(table)

    for name, snap in manifest.servers.items():
        for warn in snap.warnings:
            console.print(f"[yellow][{name}] {warn}[/yellow]")

    if commit:
        snap_dir = cfg_path.parent / cfg.workspace.snapshots_dir
        subprocess.run(["git", "add", str(snap_dir)], cwd=cfg_path.parent, check=True)
        subprocess.run(
            ["git", "commit", "-m", f"chore(snapshot): pull {manifest.snapshot_id}"],
            cwd=cfg_path.parent,
            check=True,
        )
        console.print(f"[green]Committed[/green] snapshot {manifest.snapshot_id} to Git.")
