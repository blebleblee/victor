"""Safe SSH snapshot puller for BIND9, ISC DHCP, and LAN neighbor state."""

from __future__ import annotations

import contextlib
import hashlib
import re
import shlex
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import paramiko
from pydantic import BaseModel, Field

from victor.config import (
    ServerConfig,
    VictorConfig,
    is_secret_key_path,
    is_secret_or_artifact_path,
)
from victor.parsers.bind import (
    extract_zone_includes,
    named_zone_is_dynamic,
    parse_named_conf,
    resolve_bind_zone_path,
    resolve_zone_include_candidates,
)
from victor.parsers.dhcpd import parse_dhcpd_conf
from victor.transport import ParamikoTransport, RemoteTransport

TransportFactory = Callable[[ServerConfig], RemoteTransport]
_INLINE_SECRET_RE = re.compile(
    r'(\bsecret\s+)(?:"[^"\r\n]+"|[^\s;{}\r\n]+)(\s*;)',
    re.IGNORECASE,
)
_INLINE_SECRET_BYTES_RE = re.compile(
    rb'(\bsecret\s+)(?:"[^"\r\n]+"|[^\s;{}\r\n]+)(\s*;)',
    re.IGNORECASE,
)


def _allocate_unique_timestamp_dir(
    parent: Path,
    base_timestamp: str,
    *,
    mode: int | None = None,
) -> tuple[str, Path]:
    """Atomically create `parent/<timestamp>` (appending `-2`, `-3` on same-second collisions)."""
    parent.mkdir(parents=True, exist_ok=True)
    suffix = 1
    while True:
        candidate_id = base_timestamp if suffix == 1 else f"{base_timestamp}-{suffix}"
        target = parent / candidate_id
        try:
            target.mkdir(parents=False, exist_ok=False)
            if mode is not None:
                target.chmod(mode)
            return candidate_id, target
        except FileExistsError:
            suffix += 1


class PulledFile(BaseModel):
    """Metadata for a single file captured in a snapshot."""

    remote_path: str
    local_rel_path: str
    sha256: str
    size_bytes: int


class ServerSnapshot(BaseModel):
    """Snapshot details for one server."""

    server_name: str
    role: str
    host: str
    error: str | None = None
    failed_files: list[str] = Field(default_factory=list)
    frozen_zones: list[str] = Field(default_factory=list)
    files: list[PulledFile] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class PullManifest(BaseModel):
    """Root manifest stored alongside every pulled snapshot."""

    snapshot_id: str
    created_at: str
    servers: dict[str, ServerSnapshot] = Field(default_factory=dict)


class KeyBackupResult(BaseModel):
    """Result of backing up DNSSEC and TSIG secrets outside the Git repository."""

    backup_id: str
    backup_dir: Path
    files_saved: int = 0
    warnings: list[str] = Field(default_factory=list)


def _should_skip_remote_file(remote_path: str) -> bool:
    return is_secret_or_artifact_path(remote_path)


def _detect_bom_encoding(data: bytes) -> str | None:
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    return None


def _redact_inline_secrets(
    remote_path: str,
    data: bytes,
    *,
    force_redact: bool = False,
    skip_zone_file: bool = False,
) -> tuple[bytes, int]:
    """Scrub inline `secret "...";` values from pulled non-zone text files preserving encoding."""
    if not force_redact and (skip_zone_file or remote_path.endswith(".zone")):
        return data, 0

    bom_enc = _detect_bom_encoding(data)
    if bom_enc is not None:
        text = data.decode(bom_enc, errors="replace")
        redacted, count = _INLINE_SECRET_RE.subn(r'\1"<REDACTED_BY_VICTOR>"\2', text)
        if count == 0:
            return data, 0
        return redacted.encode(bom_enc), count

    if not force_redact and b"\x00" in data:
        return data, 0

    redacted_bytes, count = _INLINE_SECRET_BYTES_RE.subn(rb'\1"<REDACTED_BY_VICTOR>"\2', data)
    if count == 0:
        return data, 0
    return redacted_bytes, count


def _write_snapshot_bytes(
    *,
    snapshot_root: Path,
    server_name: str,
    remote_path: str,
    data: bytes,
) -> PulledFile:
    rel_under_server = remote_path.lstrip("/")
    local_rel = Path(server_name) / "files" / rel_under_server
    dest = snapshot_root / local_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)

    digest = hashlib.sha256(data).hexdigest()
    return PulledFile(
        remote_path=remote_path,
        local_rel_path=local_rel.as_posix(),
        sha256=digest,
        size_bytes=len(data),
    )


def _write_diagnostic(
    *,
    snapshot_root: Path,
    server_name: str,
    filename: str,
    content: str,
) -> None:
    dest = snapshot_root / server_name / "diagnostics" / filename
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")


def _collect_remote_targets(
    transport: RemoteTransport,
    server: ServerConfig,
    warnings: list[str],
) -> list[str]:
    paths = server.paths
    candidates: list[str] = [
        paths.named_conf,
        paths.dhcpd_conf,
        paths.dhcpd_sysconfig,
    ]
    if paths.dhcpd_include:
        candidates.append(paths.dhcpd_include)

    # SLES 15 chrooted dhcpd often places leases under /var/lib/dhcp/var/lib/dhcp/db/
    for lease_path in (paths.dhcpd_leases, "/var/lib/dhcp" + paths.dhcpd_leases):
        try:
            if transport.file_exists(lease_path):
                candidates.append(lease_path)
                break
        except (OSError, paramiko.SSHException) as exc:
            warnings.append(f"Could not check leases file {lease_path}: {exc}")

    for directory in (paths.named_include_dir, paths.named_data_dir):
        candidates.extend(transport.list_files_recursive(directory))

    # Deduplicate while preserving deterministic order.
    seen: set[str] = set()
    ordered: list[str] = []
    skipped_private = 0
    for item in candidates:
        if _should_skip_remote_file(item):
            if item.endswith(".private"):
                skipped_private += 1
            continue
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    if skipped_private > 0:
        warnings.append(
            f"Skipped {skipped_private} DNSSEC private key file(s) under "
            f"{paths.named_data_dir} (kept on server only)."
        )
    return ordered


def _live_dynamic_zones(
    transport: RemoteTransport, server: ServerConfig, warnings: list[str]
) -> list[str]:
    """Zones the live named.conf (and its includes) makes dynamic, read without side effects.

    `allow-update` (other than `none`) or `update-policy` means named keeps a journal and may
    rewrite the zone file, so pull must freeze the zone before reading it (ADR 0002).
    """

    def _load(remote: str) -> str | None:
        if _should_skip_remote_file(remote) or not transport.file_exists(remote):
            return None
        return transport.read_bytes(remote).decode("utf-8", errors="replace")

    try:
        text = _load(server.paths.named_conf)
        if text is None:
            return []
        parsed = parse_named_conf(text, source_path=server.paths.named_conf, file_loader=_load)
    except (OSError, paramiko.SSHException) as exc:
        warnings.append(f"Could not read {server.paths.named_conf} to find dynamic zones: {exc}")
        return []
    zones = [
        *parsed.zones.values(),
        *(z for vz in parsed.view_zones.values() for z in vz.values()),
    ]
    dynamic: list[str] = []
    for z in zones:
        if z.zone_type in ("master", "primary") and named_zone_is_dynamic(z):
            name = z.name.rstrip(".")
            if name not in dynamic:
                dynamic.append(name)
    return dynamic


def _pull_single_server(
    *,
    server_name: str,
    server: ServerConfig,
    ddns_zones: list[str],
    freeze_ddns: bool,
    snapshot_root: Path,
    transport: RemoteTransport,
) -> ServerSnapshot:
    snapshot = ServerSnapshot(
        server_name=server_name,
        role=server.role,
        host=server.host,
    )

    zones_to_freeze: list[str] = []
    if freeze_ddns and server.role == "primary":
        zones_to_freeze = [z.rstrip(".") for z in ddns_zones]
        zones_to_freeze.extend(
            z
            for z in _live_dynamic_zones(transport, server, snapshot.warnings)
            if z not in zones_to_freeze
        )
    frozen_zones: list[str] = []

    try:
        for zone in zones_to_freeze:
            res = transport.run(f"rndc freeze {shlex.quote(zone)}", sudo=True)
            if res.returncode == 0:
                frozen_zones.append(zone)
            else:
                detail = (res.stderr or res.stdout).strip() or f"exit {res.returncode}"
                snapshot.warnings.append(f"Failed to freeze zone '{zone}': {detail}")
        snapshot.frozen_zones = list(frozen_zones)

        initial_targets = _collect_remote_targets(transport, server, snapshot.warnings)
        pending: deque[str] = deque(initial_targets)
        seen: set[str] = set(initial_targets)
        dhcp_files: set[str] = {server.paths.dhcpd_conf}
        if server.paths.dhcpd_include:
            dhcp_files.add(server.paths.dhcpd_include)
        bind_conf_files: set[str] = {server.paths.named_conf}
        zone_files: dict[str, str] = {}
        pulled_texts: dict[str, str] = {}
        named_directory: str | None = None

        def _queue_zone_includes(zone_text: str, zone_path: str) -> None:
            for inc_raw in extract_zone_includes(zone_text):
                candidates = resolve_zone_include_candidates(
                    inc_raw,
                    directory=named_directory,
                    source_path=zone_path,
                )
                chosen = candidates[0]
                for cand in candidates:
                    if cand in seen or transport.file_exists(cand):
                        chosen = cand
                        break
                zone_files.setdefault(chosen, zone_files.get(zone_path, ""))
                if chosen not in seen and not _should_skip_remote_file(chosen):
                    seen.add(chosen)
                    pending.append(chosen)

        while pending:
            remote_path = pending.popleft()
            try:
                if not transport.file_exists(remote_path):
                    snapshot.warnings.append(f"Missing remote file: {remote_path}")
                    continue
                data = transport.read_bytes(remote_path)
            except (OSError, paramiko.SSHException) as exc:
                snapshot.failed_files.append(remote_path)
                snapshot.warnings.append(f"Could not read {remote_path}: {exc}")
                continue

            decoded_text = data.decode("utf-8", errors="replace")
            is_dhcp = remote_path in dhcp_files
            is_bind_conf = remote_path in bind_conf_files or remote_path.startswith(
                server.paths.named_include_dir.rstrip("/") + "/"
            )
            if is_dhcp:
                parsed_dhcp = parse_dhcpd_conf(
                    decoded_text,
                    source_path=remote_path,
                )
                for inc_path in parsed_dhcp.missing_includes:
                    dhcp_files.add(inc_path)
                    if inc_path not in seen and not _should_skip_remote_file(inc_path):
                        seen.add(inc_path)
                        pending.append(inc_path)
            elif is_bind_conf:
                parsed_named = parse_named_conf(decoded_text, source_path=remote_path)
                if remote_path == server.paths.named_conf or named_directory is None:
                    named_directory = parsed_named.directory
                base_dir_for_zones = named_directory or parsed_named.directory
                for inc_path in parsed_named.missing_includes:
                    bind_conf_files.add(inc_path)
                    if inc_path not in seen and not _should_skip_remote_file(inc_path):
                        seen.add(inc_path)
                        pending.append(inc_path)
                seen_zones = [
                    *parsed_named.zones.values(),
                    *(z for vz in parsed_named.view_zones.values() for z in vz.values()),
                ]
                for z in seen_zones:
                    if z.file:
                        z_path = resolve_bind_zone_path(z.file, base_dir_for_zones)
                        zone_files.setdefault(z_path, z.name)
                        if z_path in pulled_texts:
                            _queue_zone_includes(pulled_texts[z_path], z_path)
                        if z_path not in seen and not _should_skip_remote_file(z_path):
                            seen.add(z_path)
                            pending.append(z_path)
            elif remote_path in zone_files:
                _queue_zone_includes(decoded_text, remote_path)

            pulled_texts[remote_path] = decoded_text

            data, secret_count = _redact_inline_secrets(
                remote_path,
                data,
                force_redact=(is_dhcp or is_bind_conf),
                skip_zone_file=(remote_path in zone_files),
            )
            if secret_count > 0:
                snapshot.warnings.append(
                    f"Redacted {secret_count} inline secret(s) in {remote_path}."
                )
            pulled = _write_snapshot_bytes(
                snapshot_root=snapshot_root,
                server_name=server_name,
                remote_path=remote_path,
                data=data,
            )
            snapshot.files.append(pulled)

        _capture_diagnostics(
            transport=transport,
            server=server,
            server_name=server_name,
            snapshot_root=snapshot_root,
            warnings=snapshot.warnings,
        )
    finally:
        for zone in reversed(frozen_zones):
            try:
                thaw_res = transport.run(f"rndc thaw {shlex.quote(zone)}", sudo=True)
                if thaw_res.returncode != 0:
                    detail = (
                        thaw_res.stderr or thaw_res.stdout
                    ).strip() or f"exit {thaw_res.returncode}"
                    snapshot.warnings.append(f"CRITICAL: Failed to thaw zone '{zone}': {detail}")
            except (OSError, paramiko.SSHException) as exc:
                snapshot.warnings.append(f"CRITICAL: Failed to thaw zone '{zone}': {exc}")

    return snapshot


def _capture_diagnostics(
    *,
    transport: RemoteTransport,
    server: ServerConfig,
    server_name: str,
    snapshot_root: Path,
    warnings: list[str],
) -> None:
    neigh = transport.run("ip -j neigh show")
    if neigh.returncode != 0 or not neigh.stdout.strip():
        neigh = transport.run("ip neigh show")
        ext = "txt"
    else:
        ext = "json"
    if neigh.returncode == 0:
        _write_diagnostic(
            snapshot_root=snapshot_root,
            server_name=server_name,
            filename=f"neighbors.{ext}",
            content=neigh.stdout,
        )
    else:
        warnings.append("Failed to collect neighbor table (ip neigh show)")

    commands = [
        ("sockets.txt", "ss -tulnp", True),
        ("named_version.txt", "named -v", False),
        ("dhcpd_version.txt", "dhcpd --version", False),
        (
            "services.txt",
            (
                f"systemctl is-active {shlex.quote(server.paths.named_service)} "
                f"{shlex.quote(server.paths.dhcpd_service)}"
            ),
            False,
        ),
    ]
    for filename, cmd, use_sudo in commands:
        res = transport.run(cmd, sudo=use_sudo)
        output = res.stdout if res.stdout.strip() else res.stderr
        if output.strip():
            _write_diagnostic(
                snapshot_root=snapshot_root,
                server_name=server_name,
                filename=filename,
                content=output,
            )


def pull_snapshots(
    config: VictorConfig,
    *,
    base_dir: Path,
    server_filter: str | None = None,
    freeze_ddns: bool = True,
    allow_partial: bool = False,
    transport_factory: TransportFactory | None = None,
    now: datetime | None = None,
) -> PullManifest:
    """Pull BIND9, ISC DHCP, and runtime diagnostics from configured servers."""
    factory: TransportFactory = transport_factory or ParamikoTransport
    base_timestamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    snapshots_base = base_dir / config.workspace.snapshots_dir
    timestamp, snapshot_root = _allocate_unique_timestamp_dir(snapshots_base, base_timestamp)

    targets = (
        {server_filter: config.servers[server_filter]}
        if server_filter is not None
        else config.servers
    )

    manifest = PullManifest(
        snapshot_id=timestamp,
        created_at=(now or datetime.now(UTC)).isoformat(),
    )

    for server_name, server_cfg in targets.items():
        transport: RemoteTransport | None = None
        try:
            transport = factory(server_cfg)
            snap = _pull_single_server(
                server_name=server_name,
                server=server_cfg,
                ddns_zones=config.network.ddns_zones,
                freeze_ddns=freeze_ddns,
                snapshot_root=snapshot_root,
                transport=transport,
            )
            manifest.servers[server_name] = snap
        except (OSError, paramiko.SSHException) as exc:
            manifest.servers[server_name] = ServerSnapshot(
                server_name=server_name,
                role=server_cfg.role,
                host=server_cfg.host,
                error=str(exc),
                warnings=[f"Pull failed for server '{server_name}': {exc}"],
            )
        finally:
            if transport is not None:
                with contextlib.suppress(OSError, paramiko.SSHException):
                    transport.close()

    (snapshot_root / "manifest.json").write_text(
        manifest.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )
    has_failure = any(
        snap.error is not None or bool(snap.failed_files) for snap in manifest.servers.values()
    )
    has_success = any(snap.error is None and bool(snap.files) for snap in manifest.servers.values())
    if (not has_failure and manifest.servers) or (allow_partial and has_success):
        (snapshots_base / "LATEST").write_text(f"{timestamp}\n", encoding="utf-8")
    return manifest


def _is_secret_key_path(remote_path: str) -> bool:
    return is_secret_key_path(remote_path)


def _mkdirs_private(root: Path, target: Path) -> None:
    """Create `target` below `root`, every new directory `0700` (not the umask default)."""
    for directory in [*reversed(target.relative_to(root).parents), target.relative_to(root)]:
        path = root / directory
        if not path.is_dir():
            path.mkdir(mode=0o700)
        path.chmod(0o700)


def backup_dnssec_keys(
    config: VictorConfig,
    *,
    base_dir: Path,
    output_dir: Path | None = None,
    server_filter: str | None = None,
    transport_factory: TransportFactory | None = None,
    now: datetime | None = None,
) -> KeyBackupResult:
    """Back up DNSSEC private/state keys and TSIG/rndc keys outside Git (`chmod 0700/0600`)."""
    factory: TransportFactory = transport_factory or ParamikoTransport
    base_timestamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    root_dir = (
        output_dir
        if output_dir is not None
        else Path.home() / ".local" / "share" / "victor" / "key-backups" / base_dir.resolve().name
    )
    timestamp, backup_dir = _allocate_unique_timestamp_dir(root_dir, base_timestamp, mode=0o700)

    res = KeyBackupResult(backup_id=timestamp, backup_dir=backup_dir)
    if backup_dir.resolve().is_relative_to(base_dir.resolve()):
        res.warnings.append(
            f"Backup directory {backup_dir} is inside workspace {base_dir}; "
            "do NOT commit private keys to Git."
        )

    targets = (
        {server_filter: config.servers[server_filter]}
        if server_filter is not None
        else config.servers
    )
    for srv_name, srv_cfg in targets.items():
        tr: RemoteTransport | None = None
        try:
            tr = factory(srv_cfg)
            candidates = [
                "/etc/rndc.key",
                *tr.list_files_recursive(srv_cfg.paths.named_include_dir),
                *tr.list_files_recursive(srv_cfg.paths.named_data_dir),
            ]
            seen: set[str] = set()
            for remote_path in candidates:
                if remote_path in seen or not _is_secret_key_path(remote_path):
                    continue
                seen.add(remote_path)
                try:
                    if not tr.file_exists(remote_path):
                        continue
                    data = tr.read_bytes(remote_path)
                except (OSError, paramiko.SSHException) as exc:
                    res.warnings.append(f"[{srv_name}] Could not read {remote_path}: {exc}")
                    continue
                dest = backup_dir / srv_name / remote_path.lstrip("/")
                _mkdirs_private(backup_dir, dest.parent)
                dest.write_bytes(data)
                dest.chmod(0o600)
                res.files_saved += 1
        except (OSError, paramiko.SSHException) as exc:
            res.warnings.append(f"[{srv_name}] Key backup error: {exc}")
        finally:
            if tr is not None:
                with contextlib.suppress(OSError, paramiko.SSHException):
                    tr.close()

    return res
