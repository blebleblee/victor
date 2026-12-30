"""Command-line interface for Victor."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import paramiko
import typer
from rich.console import Console
from rich.table import Table

from victor import __version__
from victor.allocator import (
    AllocationError,
    add_room,
    compute_room_utilization,
    compute_subnet_summary,
    detect_room_overlaps,
    resize_room,
    suggest_next_ip,
)
from victor.audit import AuditReport, Severity, audit_workspace
from victor.build import BuildError, BuildManifest, build_configs
from victor.config import VictorConfig, load_config, render_example_config
from victor.deploy import DeployError, DeployReport, FileDiff, deploy_workspace
from victor.discovery import DiscoveryReport, discover_workspace
from victor.hosts import (
    HostOperationError,
    add_host,
    assign_host,
    promote_host,
    retire_host,
)
from victor.importer import import_snapshot_to_inventory
from victor.inventory import (
    HostMode,
    HostStatus,
    Inventory,
    ZoneKind,
    inventory_dir_path,
    load_inventory,
    save_inventory,
)
from victor.pull import backup_dnssec_keys, pull_snapshots
from victor.transport import ParamikoTransport

app = typer.Typer(
    name="victor",
    help="Victor the Cleaner — audit, reconcile, generate, and safely deploy BIND9 + ISC DHCP.",
    no_args_is_help=True,
)
room_app = typer.Typer(
    help="Manage soft per-room IP blocks across the /23 subnet.", no_args_is_help=True
)
host_app = typer.Typer(
    help="Manage inventory hosts, reservations, and lifecycle states.", no_args_is_help=True
)
app.add_typer(room_app, name="room")
app.add_typer(host_app, name="host")
console = Console(emoji=False)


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
        ("podman", False, ["--version"]),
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


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"victor {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the installed Victor version and exit.",
        ),
    ] = False,
) -> None:
    """Victor CLI root options."""


@app.command()
def version() -> None:
    """Show the installed Victor version."""
    console.print(f"victor {__version__}")


@app.command()
def doctor(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Optional victor.yaml to test SSH connectivity."),
    ] = None,
) -> None:
    """Check local tool dependencies and optional SSH server connectivity."""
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

    ssh_failed = False
    if config is not None:
        cfg_path = config.resolve()
        try:
            cfg = load_config(cfg_path)
        except (FileNotFoundError, ValueError) as exc:
            console.print(f"[red]Config error:[/red] {exc}")
            raise typer.Exit(code=1) from exc

        ssh_table = Table(title="Victor SSH Connectivity Check")
        ssh_table.add_column("Server", style="bold")
        ssh_table.add_column("Host")
        ssh_table.add_column("Status")
        ssh_table.add_column("Details")
        for srv_name, srv_cfg in cfg.servers.items():
            try:
                tr = ParamikoTransport(srv_cfg, timeout=5.0)
                try:
                    res = tr.run("hostname")
                    host_out = res.stdout.strip() or "connected"
                finally:
                    tr.close()
                ssh_table.add_row(srv_name, srv_cfg.host, "[green]OK[/green]", host_out)
            except (OSError, paramiko.SSHException) as exc:
                ssh_failed = True
                ssh_table.add_row(srv_name, srv_cfg.host, "[red]FAIL[/red]", str(exc))
        console.print(ssh_table)

    if missing_required or ssh_failed:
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

    gitignore_path = root / ".gitignore"
    if not gitignore_path.exists() or force:
        gitignore_path.write_text(
            "# Victor workspace secrets & ephemeral build artifacts\n"
            ".env\n"
            ".env.*\n"
            "!.env.example\n"
            "*.key\n"
            "*.pem\n"
            "*tsig*\n"
            "victor.local.yaml\n"
            "generated/\n"
            "!generated/.gitkeep\n",
            encoding="utf-8",
        )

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
    allow_partial: Annotated[
        bool,
        typer.Option(
            "--allow-partial",
            help="Update LATEST, commit, and exit 0 even if one server fails.",
        ),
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

    try:
        manifest = pull_snapshots(
            cfg,
            base_dir=cfg_path.parent,
            server_filter=server,
            freeze_ddns=not no_freeze,
            allow_partial=allow_partial,
        )
    except (OSError, paramiko.SSHException) as exc:
        console.print(f"[red]Pull error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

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

    failed_servers = [
        name
        for name, snap in manifest.servers.items()
        if snap.error is not None or bool(snap.failed_files)
    ]
    if failed_servers and (not allow_partial or len(failed_servers) == len(manifest.servers)):
        if allow_partial:
            console.print("[red]Pull failed for all target servers.[/red]")
        else:
            joined = ", ".join(failed_servers)
            console.print(
                f"[red]Pull incomplete for server(s): {joined}.[/red] "
                "LATEST was not updated. Re-run with --allow-partial to keep a partial snapshot."
            )
        raise typer.Exit(code=1)

    if commit:
        snap_dir = cfg_path.parent / cfg.workspace.snapshots_dir
        try:
            subprocess.run(["git", "add", "--", str(snap_dir)], cwd=cfg_path.parent, check=True)
            subprocess.run(
                [
                    "git",
                    "commit",
                    "--only",
                    "-m",
                    f"chore(snapshot): pull {manifest.snapshot_id}",
                    "--",
                    str(snap_dir),
                ],
                cwd=cfg_path.parent,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            console.print(f"[red]Git commit error:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        console.print(f"[green]Committed[/green] snapshot {manifest.snapshot_id} to Git.")


@app.command("backup-keys")
def backup_keys_cmd(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Off-Git key backup dir (default ~/.local/share/victor/key-backups/<project>).",
        ),
    ] = None,
    server: Annotated[
        str | None,
        typer.Option("--server", "-s", help="Back up keys from a single named server."),
    ] = None,
) -> None:
    """Safely back up DNSSEC and TSIG/rndc key files outside the Git repository."""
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

    res = backup_dnssec_keys(
        cfg,
        base_dir=cfg_path.parent,
        output_dir=output,
        server_filter=server,
    )
    console.print(
        f"[green]Backed up[/green] {res.files_saved} key/secret file(s) to {res.backup_dir}"
    )
    for warn in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


_SEVERITY_STYLES: dict[Severity, str] = {
    "pass": "[green]PASS[/green]",
    "info": "[cyan]INFO[/cyan]",
    "warn": "[yellow]WARN[/yellow]",
    "fail": "[red]FAIL[/red]",
}


def _render_audit_report(report: AuditReport) -> None:
    table = Table(title=f"Victor Audit (Snapshot {report.snapshot_id})")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Server", style="bold", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Check")
    table.add_column("Details")

    for finding in report.findings:
        detail = finding.detail
        if finding.remediation:
            detail = f"{detail}\n[dim]Fix: {finding.remediation}[/dim]"
        table.add_row(
            _SEVERITY_STYLES[finding.severity],
            finding.server,
            finding.category,
            finding.title,
            detail,
        )

    console.print(table)
    counts = report.counts
    console.print(
        f"Summary: [green]{counts['pass']} pass[/green], "
        f"[cyan]{counts['info']} info[/cyan], "
        f"[yellow]{counts['warn']} warn[/yellow], "
        f"[red]{counts['fail']} fail[/red]"
    )


@app.command()
def audit(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    snapshot: Annotated[
        str | None,
        typer.Option("--snapshot", "-s", help="Snapshot ID to audit (defaults to LATEST)."),
    ] = None,
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Also run named-checkconf, named-checkzone, dhcpd -t, and dig over SSH.",
        ),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Exit with code 1 on warnings as well as failures."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON audit report."),
    ] = False,
) -> None:
    """Audit pulled BIND9, AdGuard forwarder, and ISC DHCP failover configurations."""
    cfg_path = config.resolve()
    try:
        cfg = load_config(cfg_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    try:
        report = audit_workspace(
            cfg,
            base_dir=cfg_path.parent,
            snapshot_id=snapshot,
            live=live,
        )
    except FileNotFoundError as exc:
        console.print(f"[red]Snapshot error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    except (OSError, paramiko.SSHException) as exc:
        console.print(f"[red]Live audit SSH error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _render_audit_report(report)

    if report.has_failures(strict=strict):
        raise typer.Exit(code=1)


def _load_workspace_and_inventory(config: Path) -> tuple[VictorConfig, Path, Inventory]:
    cfg_path = config.resolve()
    try:
        cfg = load_config(cfg_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    inv_dir = inventory_dir_path(cfg, cfg_path.parent)
    try:
        inv = load_inventory(inv_dir)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Inventory error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    return cfg, inv_dir, inv


def _parse_ipv4_opt(value: str | None) -> ipaddress.IPv4Address | None:
    if value is None:
        return None
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        console.print(f"[red]Invalid IPv4 address:[/red] {value}")
        raise typer.Exit(code=1) from exc


@app.command("import")
def import_cmd(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    snapshot: Annotated[
        str | None,
        typer.Option("--snapshot", "-s", help="Snapshot ID to import (defaults to LATEST)."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing inventory/*.yaml files."),
    ] = False,
    merge: Annotated[
        bool,
        typer.Option("--merge", help="Preserve existing rooms/hosts and add new snapshot hosts."),
    ] = False,
    allow_missing_includes: Annotated[
        bool,
        typer.Option(
            "--allow-missing-includes",
            help="Import even when a zone file references a $INCLUDE missing from the snapshot.",
        ),
    ] = False,
) -> None:
    """Bootstrap or merge `inventory/*.yaml` from a pulled snapshot."""
    cfg_path = config.resolve()
    try:
        cfg = load_config(cfg_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    try:
        res = import_snapshot_to_inventory(
            cfg,
            base_dir=cfg_path.parent,
            snapshot_id=snapshot,
            force=force,
            merge=merge,
            allow_missing_includes=allow_missing_includes,
        )
    except (FileNotFoundError, FileExistsError, ValueError) as exc:
        console.print(f"[red]Import error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Imported Snapshot {res.snapshot_id}")
    table.add_column("Metric", style="bold")
    table.add_column("Count", justify="right")
    table.add_row("DHCP reserved hosts added", str(res.reserved_hosts))
    table.add_row("DNS static hosts added", str(res.static_hosts))
    if res.disabled_hosts:
        table.add_row("Switched-off DHCP reservations kept", str(res.disabled_hosts))
    if res.merged_existing_hosts:
        table.add_row("Preserved existing hosts", str(res.merged_existing_hosts))
    table.add_row("DDNS dynamic records skipped", str(res.skipped_ddns_records))
    table.add_row("Extra DNS records preserved", str(res.extra_records))
    console.print(table)
    console.print(f"[green]Saved[/green] YAML inventory to {res.inventory_dir}")
    for warn in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@room_app.command("list")
def room_list(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """List rooms and inspect /23 IP utilization."""
    cfg, _, inv = _load_workspace_and_inventory(config)
    srv_ips = cfg.server_ipv4_addresses()
    summary = compute_subnet_summary(inv, reserved_ips=srv_ips)
    stats = compute_room_utilization(inv, reserved_ips=srv_ips)
    overlaps = detect_room_overlaps(inv)

    table = Table(title=f"Rooms & IP Blocks ({summary.subnet_cidr})")
    table.add_column("Room", style="bold")
    table.add_column("Range")
    table.add_column("Used / Total", justify="right")
    table.add_column("Free", justify="right")
    table.add_column("Overflow", justify="right")
    table.add_column("Zone")
    table.add_column("Description")

    for r in stats:
        pct = f"{r.utilization_pct:.0f}%"
        table.add_row(
            r.room_id,
            f"{r.start_ip} - {r.end_ip}",
            f"{r.used_ips}/{r.total_ips} ({pct})",
            str(r.free_ips),
            str(r.overflow_hosts),
            r.default_zone,
            r.description,
        )
    console.print(table)
    console.print(
        f"Subnet {summary.subnet_cidr}: {summary.usable_ips} usable | "
        f"{summary.assigned_host_ips} host IPs | "
        f"{summary.dynamic_pool_ips} dynamic pool | "
        f"{summary.free_ips} free"
    )
    for id_a, id_b, rng in overlaps:
        console.print(f"[red]Overlap:[/red] '{id_a}' and '{id_b}' overlap on {rng}")


@room_app.command("add")
def room_add(
    room_id: Annotated[str, typer.Argument(help="Room identifier (e.g. office, lab).")],
    start_ip: Annotated[str, typer.Argument(help="Start IPv4 address of the soft room block.")],
    end_ip: Annotated[str, typer.Argument(help="End IPv4 address of the soft room block.")],
    description: Annotated[str, typer.Option("--description", "-d", help="Room description.")] = "",
    zone: Annotated[
        ZoneKind, typer.Option("--zone", "-z", help="Default DNS zone for hosts in this room.")
    ] = "main",
    no_overflow: Annotated[
        bool, typer.Option("--no-overflow", help="Disallow overflow outside this room block.")
    ] = False,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Create a new soft IP block for a room."""
    _, inv_dir, inv = _load_workspace_and_inventory(config)
    s_ip = _parse_ipv4_opt(start_ip)
    e_ip = _parse_ipv4_opt(end_ip)
    assert s_ip is not None and e_ip is not None

    try:
        add_room(
            inv,
            room_id=room_id,
            start_ip=s_ip,
            end_ip=e_ip,
            description=description,
            allow_overflow=not no_overflow,
            default_zone=zone,
        )
        # Re-tag unassigned hosts that now fall inside the new room block.
        for host in inv.hosts:
            if host.room is None and host.ip is not None and int(s_ip) <= int(host.ip) <= int(e_ip):
                host.room = room_id.strip().lower()
        save_inventory(inv, inv_dir)
    except (AllocationError, ValueError) as exc:
        console.print(f"[red]Room error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Added room[/green] '{room_id.strip().lower()}' ({s_ip} - {e_ip}).")


@room_app.command("resize")
def room_resize(
    room_id: Annotated[str, typer.Argument(help="Existing room identifier.")],
    start_ip: Annotated[str, typer.Argument(help="New start IPv4 address.")],
    end_ip: Annotated[str, typer.Argument(help="New end IPv4 address.")],
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Resize an existing room's soft IP block."""
    _, inv_dir, inv = _load_workspace_and_inventory(config)
    s_ip = _parse_ipv4_opt(start_ip)
    e_ip = _parse_ipv4_opt(end_ip)
    assert s_ip is not None and e_ip is not None

    try:
        warnings = resize_room(inv, room_id=room_id, start_ip=s_ip, end_ip=e_ip)
        save_inventory(inv, inv_dir)
    except (AllocationError, ValueError) as exc:
        console.print(f"[red]Room error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Resized room[/green] '{room_id}' to {s_ip} - {e_ip}.")
    for warn in warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@room_app.command("remove")
def room_remove(
    room_id: Annotated[str, typer.Argument(help="Room identifier to remove.")],
    force: Annotated[
        bool, typer.Option("--force", help="Unassign hosts referencing this room.")
    ] = False,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Remove a room block from inventory/rooms.yaml."""
    _, inv_dir, inv = _load_workspace_and_inventory(config)
    clean_id = room_id.strip().lower()
    if clean_id not in inv.rooms:
        console.print(f"[red]Unknown room:[/red] '{clean_id}'")
        raise typer.Exit(code=1)

    referencing = [h for h in inv.hosts if h.room == clean_id]
    if referencing and not force:
        console.print(
            f"[red]Room '{clean_id}' is referenced by {len(referencing)} host(s); "
            "pass --force to unassign them.[/red]"
        )
        raise typer.Exit(code=1)

    for h in referencing:
        h.room = None
    del inv.rooms[clean_id]
    save_inventory(inv, inv_dir)
    console.print(f"[green]Removed room[/green] '{clean_id}'.")


@room_app.command("next-ip")
def room_next_ip(
    room_id: Annotated[str, typer.Argument(help="Room identifier to inspect.")],
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Suggest the next free IP address for a room."""
    cfg, _, inv = _load_workspace_and_inventory(config)
    clean_room = room_id.strip().lower()
    room_def = inv.rooms.get(clean_room)
    try:
        alloc = suggest_next_ip(
            inv,
            room_id=clean_room,
            zone=room_def.default_zone if room_def is not None else None,
            reserved_ips=cfg.server_ipv4_addresses(),
        )
    except AllocationError as exc:
        console.print(f"[red]Allocation error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"Next IP for '{alloc.room}': [bold]{alloc.ip}[/bold]")
    if alloc.warning:
        console.print(f"[yellow]Warning:[/yellow] {alloc.warning}")


@host_app.command("list")
def host_list(
    room: Annotated[str | None, typer.Option("--room", "-r", help="Filter by room.")] = None,
    zone: Annotated[ZoneKind | None, typer.Option("--zone", "-z", help="Filter by zone.")] = None,
    status: Annotated[
        HostStatus | None, typer.Option("--status", help="Filter by lifecycle status.")
    ] = None,
    mode: Annotated[
        HostMode | None, typer.Option("--mode", help="Filter by allocation mode.")
    ] = None,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """List hosts from inventory/hosts.yaml."""
    _, _, inv = _load_workspace_and_inventory(config)
    inv.sort_hosts()

    filtered = [
        h
        for h in inv.hosts
        if (room is None or h.room == room.strip().lower())
        and (zone is None or h.zone == zone)
        and (status is None or h.status == status)
        and (mode is None or h.mode == mode)
    ]

    table = Table(title=f"Inventory Hosts ({len(filtered)})")
    table.add_column("Hostname", style="bold")
    table.add_column("Zone")
    table.add_column("IP")
    table.add_column("MAC")
    table.add_column("Mode")
    table.add_column("Status")
    table.add_column("Room")

    for h in filtered:
        table.add_row(
            h.hostname,
            h.zone,
            str(h.ip) if h.ip else "-",
            h.mac or "-",
            h.mode,
            h.status,
            h.room or "-",
        )
    console.print(table)


@host_app.command("add")
def host_add(
    hostname: Annotated[str, typer.Argument(help="DNS hostname label (e.g. nas, printer).")],
    mac: Annotated[str | None, typer.Option("--mac", "-m", help="Ethernet MAC address.")] = None,
    ip: Annotated[
        str | None, typer.Option("--ip", help="Explicit IPv4 (auto-assigned from room if omitted).")
    ] = None,
    room: Annotated[str | None, typer.Option("--room", "-r", help="Target room ID.")] = None,
    zone: Annotated[
        ZoneKind | None,
        typer.Option("--zone", "-z", help="DNS zone (main, lab, or extra zone domain)."),
    ] = None,
    mode: Annotated[
        HostMode, typer.Option("--mode", help="Host mode (reserved, static, dynamic).")
    ] = "reserved",
    status: Annotated[
        HostStatus, typer.Option("--status", help="Initial status (active, pending).")
    ] = "active",
    description: Annotated[str, typer.Option("--description", "-d", help="Notes.")] = "",
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Add a host to inventory, auto-picking the next free IP in its room when omitted."""
    cfg, inv_dir, inv = _load_workspace_and_inventory(config)
    parsed_ip = _parse_ipv4_opt(ip)

    try:
        res = add_host(
            inv,
            hostname=hostname,
            zone=zone,
            ip=parsed_ip,
            mac=mac,
            room=room,
            mode=mode,
            status=status,
            description=description,
            reserved_ips=cfg.server_ipv4_addresses(),
        )
        save_inventory(inv, inv_dir)
    except (HostOperationError, AllocationError, ValueError) as exc:
        console.print(f"[red]Host error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Added host[/green] '{res.host.hostname}' ({res.host.zone}) -> "
        f"{res.host.ip or 'no-ip'} [room={res.host.room or '-'}]"
    )
    for warn in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@host_app.command("assign")
def host_assign(
    hostname: Annotated[str, typer.Argument(help="Existing hostname to update.")],
    room: Annotated[str | None, typer.Option("--room", "-r", help="Assign room ID.")] = None,
    ip: Annotated[str | None, typer.Option("--ip", help="Assign explicit IPv4.")] = None,
    auto_ip: Annotated[
        bool, typer.Option("--auto-ip", help="Allocate next free IP from target room.")
    ] = False,
    zone: Annotated[
        ZoneKind | None, typer.Option("--zone", "-z", help="Disambiguate host zone.")
    ] = None,
    mac: Annotated[str | None, typer.Option("--mac", "-m", help="Update MAC address.")] = None,
    mode: Annotated[HostMode | None, typer.Option("--mode", help="Update host mode.")] = None,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Assign or update a host's room, IP, MAC, or mode."""
    cfg, inv_dir, inv = _load_workspace_and_inventory(config)
    parsed_ip = _parse_ipv4_opt(ip)

    try:
        res = assign_host(
            inv,
            hostname=hostname,
            zone=zone,
            room=room,
            ip=parsed_ip,
            auto_ip=auto_ip,
            mac=mac,
            mode=mode,
            reserved_ips=cfg.server_ipv4_addresses(),
        )
        save_inventory(inv, inv_dir)
    except (HostOperationError, AllocationError, ValueError) as exc:
        console.print(f"[red]Host error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Updated host[/green] '{res.host.hostname}' -> "
        f"{res.host.ip or 'no-ip'} [room={res.host.room or '-'}]"
    )
    for warn in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@host_app.command("promote")
def host_promote(
    hostname: Annotated[str, typer.Argument(help="Pending or offline hostname to promote.")],
    room: Annotated[str | None, typer.Option("--room", "-r", help="Target room ID.")] = None,
    ip: Annotated[str | None, typer.Option("--ip", help="Explicit IPv4 address.")] = None,
    mode: Annotated[
        HostMode, typer.Option("--mode", help="Target mode (reserved or static).")
    ] = "reserved",
    zone: Annotated[
        ZoneKind | None, typer.Option("--zone", "-z", help="Disambiguate host zone.")
    ] = None,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Promote a `pending` host to `active` and allocate an IP if needed."""
    cfg, inv_dir, inv = _load_workspace_and_inventory(config)
    parsed_ip = _parse_ipv4_opt(ip)

    try:
        res = promote_host(
            inv,
            hostname=hostname,
            zone=zone,
            room=room,
            ip=parsed_ip,
            mode=mode,
            reserved_ips=cfg.server_ipv4_addresses(),
        )
        save_inventory(inv, inv_dir)
    except (HostOperationError, AllocationError, ValueError) as exc:
        console.print(f"[red]Host error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Promoted host[/green] '{res.host.hostname}' -> active "
        f"({res.host.ip or 'no-ip'}, room={res.host.room or '-'})"
    )
    for warn in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@host_app.command("retire")
def host_retire(
    hostname: Annotated[str, typer.Argument(help="Hostname to retire.")],
    zone: Annotated[
        ZoneKind | None, typer.Option("--zone", "-z", help="Disambiguate host zone.")
    ] = None,
    keep_ip: Annotated[
        bool, typer.Option("--keep-ip", help="Retain historical IP on the retired entry.")
    ] = False,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to victor.yaml.")] = Path(
        "victor.yaml"
    ),
) -> None:
    """Retire a host without deleting its inventory record."""
    _, inv_dir, inv = _load_workspace_and_inventory(config)
    try:
        host = retire_host(inv, hostname=hostname, zone=zone, release_ip=not keep_ip)
        save_inventory(inv, inv_dir)
    except (HostOperationError, ValueError) as exc:
        console.print(f"[red]Host error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Retired host[/green] '{host.hostname}' ({host.zone}).")


_DISCOVERY_ACTION_STYLES: dict[str, str] = {
    "new_pending": "[cyan]NEW PENDING[/cyan]",
    "reactivated": "[green]REACTIVATED[/green]",
    "confirmed": "[dim]CONFIRMED[/dim]",
    "marked_offline": "[yellow]OFFLINE[/yellow]",
    "enriched_mac": "[blue]MAC LEARNED[/blue]",
    "ip_conflict": "[red]CONFLICT[/red]",
    "retired_seen": "[yellow]RETIRED SEEN[/yellow]",
}


def _render_discovery_report(report: DiscoveryReport, *, show_confirmed: bool) -> None:
    table = Table(
        title=f"Victor Discovery (Snapshot {report.snapshot_id}"
        f"{', dry-run' if report.dry_run else ''})"
    )
    table.add_column("Action", no_wrap=True)
    table.add_column("Hostname", style="bold")
    table.add_column("IP")
    table.add_column("MAC")
    table.add_column("Details")

    for change in report.changes:
        if change.action == "confirmed" and not show_confirmed:
            continue
        table.add_row(
            _DISCOVERY_ACTION_STYLES.get(change.action, change.action),
            change.hostname,
            change.ip or "-",
            change.mac or "-",
            change.detail,
        )

    console.print(table)
    counts = report.summary_counts
    console.print(
        f"Observed {report.observations_count} device(s) | "
        f"[cyan]{counts['new_pending']} new pending[/cyan], "
        f"[green]{counts['reactivated']} reactivated[/green], "
        f"[dim]{counts['confirmed']} confirmed[/dim], "
        f"[yellow]{counts['marked_offline']} marked offline[/yellow], "
        f"[red]{counts['ip_conflict']} conflict(s)[/red]"
    )
    for warn in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@app.command()
def discover(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    snapshot: Annotated[
        str | None,
        typer.Option("--snapshot", "-s", help="Snapshot ID to inspect (defaults to LATEST)."),
    ] = None,
    scan: Annotated[
        bool,
        typer.Option("--scan", help="Run active `nmap -sn` scan and merge with snapshot data."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview discovery changes without modifying hosts.yaml."),
    ] = False,
    keep_active: Annotated[
        bool,
        typer.Option("--keep-active", help="Do not transition unseen active hosts to offline."),
    ] = False,
    show_all: Annotated[
        bool,
        typer.Option("--all", help="Include unchanged confirmed active hosts in output table."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON discovery report."),
    ] = False,
) -> None:
    """Reconcile dhcpd.leases, ARP/ip neigh, and optional scan against inventory."""
    cfg, _, _ = _load_workspace_and_inventory(config)
    cfg_path = config.resolve()

    try:
        report = discover_workspace(
            cfg,
            base_dir=cfg_path.parent,
            snapshot_id=snapshot,
            scan=scan,
            dry_run=dry_run,
            mark_offline=not keep_active,
        )
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        console.print(f"[red]Discovery error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _render_discovery_report(report, show_confirmed=show_all)
        if dry_run:
            console.print("[dim]Dry-run mode: inventory/hosts.yaml was not modified.[/dim]")


def _render_build_manifest(manifest: BuildManifest, output_dir: Path) -> None:
    files_table = Table(title=f"Victor Build Output ({output_dir})")
    files_table.add_column("Server", style="bold")
    files_table.add_column("Target Path")
    files_table.add_column("SHA-256")
    for f in manifest.files:
        files_table.add_row(f.server, f.remote_path, f.sha256[:12])
    console.print(files_table)

    if manifest.validations:
        val_table = Table(title="Build Validations")
        val_table.add_column("Backend")
        val_table.add_column("Server", style="bold")
        val_table.add_column("Check")
        val_table.add_column("Status")
        val_table.add_column("Details")
        status_styles = {
            "pass": "[green]PASS[/green]",
            "fail": "[red]FAIL[/red]",
            "skipped": "[yellow]SKIPPED[/yellow]",
        }
        for v in manifest.validations:
            val_table.add_row(
                v.backend,
                v.server,
                v.name,
                status_styles[v.status],
                v.detail,
            )
        console.print(val_table)

    for warn in manifest.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@app.command()
def build(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    snapshot: Annotated[
        str | None,
        typer.Option(
            "--snapshot",
            "-s",
            help="Snapshot ID used to preserve DDNS DHCID records and SOA serial floor.",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Override generated output directory."),
    ] = None,
    serial: Annotated[
        int | None,
        typer.Option("--serial", help="Explicit SOA serial override."),
    ] = None,
    no_preserve_ddns: Annotated[
        bool,
        typer.Option("--no-preserve-ddns", help="Do not merge DDNS DHCID records from snapshot."),
    ] = False,
    no_validate: Annotated[
        bool,
        typer.Option("--no-validate", help="Skip self-audit and native syntax validators."),
    ] = False,
    require_validation: Annotated[
        bool,
        typer.Option(
            "--require-validation",
            help="Require all BIND9 and DHCP checks via local tools, Podman, or Docker.",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON build manifest."),
    ] = False,
) -> None:
    """Render primary/secondary BIND9 and ISC DHCP configs and run validators."""
    cfg_path = config.resolve()
    try:
        cfg = load_config(cfg_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    target_dir = (
        output.resolve() if output is not None else (cfg_path.parent / cfg.workspace.generated_dir)
    )
    try:
        manifest = build_configs(
            cfg,
            base_dir=cfg_path.parent,
            output_dir=target_dir,
            snapshot_id=snapshot,
            explicit_serial=serial,
            preserve_ddns=not no_preserve_ddns,
            validate=not no_validate,
            require_validation=require_validation,
        )
    except (FileNotFoundError, BuildError, ValueError) as exc:
        console.print(f"[red]Build error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(manifest.model_dump_json(indent=2))
    else:
        _render_build_manifest(manifest, target_dir)


def _render_deploy_diffs(diffs: list[FileDiff]) -> None:
    changed = [d for d in diffs if d.changed]
    if not changed:
        console.print("[green]No config changes detected against live servers.[/green]")
        return
    for diff in changed:
        console.print(f"\n[bold cyan]--- {diff.server}:{diff.remote_path} ---[/bold cyan]")
        console.print(diff.unified_diff.rstrip(), markup=False)


def _render_deploy_report(report: DeployReport) -> None:
    table = Table(title=f"Victor Deploy ({report.deploy_id})")
    table.add_column("Server", style="bold")
    table.add_column("Role")
    table.add_column("Changed", justify="right")
    table.add_column("Validated")
    table.add_column("Swapped")
    table.add_column("Reloaded")
    table.add_column("Smoke")
    table.add_column("Rollback")

    for srv_name, srv in report.servers.items():
        smoke_ok = all(c.passed for c in srv.smoke_checks) if srv.smoke_checks else None
        smoke_str = (
            "[green]PASS[/green]"
            if smoke_ok is True
            else ("[red]FAIL[/red]" if smoke_ok is False else "-")
        )
        table.add_row(
            srv_name,
            srv.role,
            str(srv.files_changed),
            "yes" if srv.validated else "no",
            "yes" if srv.swapped else "no",
            "yes" if srv.reloaded else "no",
            smoke_str,
            "[yellow]YES[/yellow]" if srv.rolled_back else "no",
        )
    console.print(table)
    for srv_name, srv in report.servers.items():
        for warn in srv.warnings:
            console.print(f"[yellow][{srv_name}] {warn}[/yellow]")
    if report.error:
        console.print(f"[red]Deploy error:[/red] {report.error}")


@app.command()
def deploy(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to victor.yaml."),
    ] = Path("victor.yaml"),
    generated: Annotated[
        Path | None,
        typer.Option("--generated", "-g", help="Override generated configs directory."),
    ] = None,
    server: Annotated[
        str | None,
        typer.Option("--server", "-s", help="Deploy to a single named server instead of all."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview unified diffs without modifying live servers."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip interactive confirmation prompt."),
    ] = False,
    no_freeze: Annotated[
        bool,
        typer.Option(
            "--no-freeze",
            help=(
                "DANGEROUS: Skip rndc freeze/thaw around DDNS zones (unflushed .jnl leases "
                "may be lost and BIND journals can desynchronize)."
            ),
        ),
    ] = False,
    force_reload: Annotated[
        bool,
        typer.Option(
            "--force-reload",
            help="Force backup, reload, and smoke tests even when no file diffs exist.",
        ),
    ] = False,
    allow_unvalidated: Annotated[
        bool,
        typer.Option(
            "--allow-unvalidated",
            help="Allow builds that skipped one or more build-time validation checks.",
        ),
    ] = False,
    smoke_domain: Annotated[
        str,
        typer.Option("--smoke-domain", help="Domain queried for AdGuard upstream smoke test."),
    ] = ".",
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON deploy report."),
    ] = False,
) -> None:
    """Deploy staged BIND9 and ISC DHCP configs over SSH with rollback."""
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

    if json_output and not dry_run and not yes:
        console.print(
            "[red]Error:[/red] --json cannot prompt interactively; pass --yes or --dry-run."
        )
        raise typer.Exit(code=1)

    gen_dir = (
        generated.resolve()
        if generated is not None
        else (cfg_path.parent / cfg.workspace.generated_dir)
    )

    def _confirm(diffs: list[FileDiff]) -> bool:
        if json_output:
            return False
        _render_deploy_diffs(diffs)
        if not any(d.changed for d in diffs):
            return True
        return typer.confirm("Apply these changes to live servers?", default=False)

    try:
        report = deploy_workspace(
            cfg,
            base_dir=cfg_path.parent,
            generated_dir=gen_dir,
            server_filter=server,
            dry_run=dry_run,
            auto_approve=yes,
            freeze_ddns=not no_freeze,
            force_reload=force_reload,
            allow_unvalidated=allow_unvalidated,
            smoke_domain=smoke_domain,
            confirm_callback=_confirm,
        )
    except (DeployError, OSError, paramiko.SSHException) as exc:
        console.print(f"[red]Deploy failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        if dry_run:
            _render_deploy_diffs(report.diffs)
        _render_deploy_report(report)
        if report.aborted:
            console.print("[yellow]Deployment cancelled by user.[/yellow]")

    if not report.succeeded:
        raise typer.Exit(code=1)
