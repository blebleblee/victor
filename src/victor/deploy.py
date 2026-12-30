"""Transactional SSH deployment, DDNS freeze/thaw, smoke tests, and auto-rollback."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import posixpath
import re
import shlex
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import paramiko
from pydantic import BaseModel, Field

from victor.build import (
    BuildManifest,
    compute_build_input_hashes,
    extract_preserved_ddns_records,
    reverse_subnets_for_cidr,
    zone_origin_for_path,
)
from victor.config import ServerConfig, VictorConfig
from victor.inventory import Inventory, inventory_dir_path, inventory_exists, load_inventory
from victor.parsers.bind import FileLoader, parse_named_conf, parse_zone_file
from victor.transport import CommandResult, ParamikoTransport, RemoteTransport

TransportFactory = Callable[[ServerConfig], RemoteTransport]
ConfirmCallback = Callable[[list["FileDiff"]], bool]
_DEPLOY_LOCK = "/var/backups/victor/.deploy-lock"
_BACKUP_DIR_NAME_RE = re.compile(r"^([0-9]{8}T[0-9]{6}Z)(?:-([0-9]+))?$")


def _zone_origin_from_path(
    remote_path: str, zone_files: dict[str, str] | None = None
) -> str | None:
    """Zone origin of a deployed file: the manifest's zone map, else the `<origin>.zone` name."""
    return zone_origin_for_path(remote_path, zone_files)


def _backup_dir_sort_key(name: str) -> tuple[str, int]:
    match = _BACKUP_DIR_NAME_RE.match(name)
    if match is None:
        return (name, 0)
    return (match.group(1), int(match.group(2) or 1))


def _allocate_remote_deploy_id(
    transports: dict[str, RemoteTransport],
    server_names: list[str],
    base_id: str,
) -> str:
    """Choose a collision-free `/var/backups/victor/<id>` name across target servers."""
    suffix = 1
    while True:
        candidate = base_id if suffix == 1 else f"{base_id}-{suffix}"
        backup_dir = f"/var/backups/victor/{candidate}"
        if not any(transports[s].is_dir(backup_dir) for s in server_names):
            return candidate
        suffix += 1


def _prune_old_backups(
    transport: RemoteTransport,
    *,
    keep: int,
    warnings: list[str],
) -> None:
    """Keep only the newest `keep` timestamped `/var/backups/victor` directories."""
    if keep <= 0:
        return
    ls_res = _safe_remote_run(
        transport,
        "ls -1 /var/backups/victor 2>/dev/null || true",
        sudo=True,
        warnings=warnings,
        context="List old deploy backups",
    )
    if ls_res is None or ls_res.returncode != 0:
        return
    names = [
        line.strip()
        for line in ls_res.stdout.splitlines()
        if _BACKUP_DIR_NAME_RE.match(line.strip())
    ]
    names.sort(key=_backup_dir_sort_key)
    excess = len(names) - keep
    if excess <= 0:
        return
    for old_name in names[:excess]:
        old_path = f"/var/backups/victor/{old_name}"
        _safe_remote_run(
            transport,
            f"rm -rf {shlex.quote(old_path)}",
            sudo=True,
            warnings=warnings,
            context=f"Prune old deploy backup {old_path}",
        )


class DeployError(RuntimeError):
    """Raised when pre-deploy preconditions fail before swapping live files."""


class FileDiff(BaseModel):
    """Unified diff preview for one target configuration or zone file."""

    server: str
    remote_path: str
    changed: bool
    is_new: bool = False
    unified_diff: str = ""


class SmokeCheckResult(BaseModel):
    """Result of a post-deploy smoke test check."""

    server: str
    check: str
    passed: bool
    detail: str


class ServerDeployResult(BaseModel):
    """Per-server deployment outcome."""

    server: str
    role: str
    backup_dir: str | None = None
    files_changed: int = 0
    files_unchanged: int = 0
    skipped_unchanged: bool = False
    frozen_zones: list[str] = Field(default_factory=list)
    validated: bool = False
    swapped: bool = False
    reloaded: bool = False
    rolled_back: bool = False
    smoke_checks: list[SmokeCheckResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DeployReport(BaseModel):
    """Root deployment report returned by `deploy_workspace`."""

    deploy_id: str
    dry_run: bool = False
    aborted: bool = False
    succeeded: bool = False
    rolled_back: bool = False
    error: str | None = None
    diffs: list[FileDiff] = Field(default_factory=list)
    servers: dict[str, ServerDeployResult] = Field(default_factory=dict)


def _load_verified_manifest_targets(
    config: VictorConfig,
    *,
    generated_dir: Path,
    server_filter: str | None,
    allow_unvalidated: bool = False,
    inventory: Inventory | None = None,
) -> tuple[
    dict[str, list[tuple[str, bytes]]], list[str], dict[str, int], set[str] | None, dict[str, str]
]:
    """Load and SHA-256 verify generated files against `build-manifest.json`."""
    if not generated_dir.is_dir():
        raise DeployError(
            f"Generated directory not found at {generated_dir}. Run 'victor build' first."
        )

    manifest_path = generated_dir / "build-manifest.json"
    if not manifest_path.is_file():
        raise DeployError(
            f"Verified build-manifest.json not found under {generated_dir}. "
            "Run 'victor build' before deploying."
        )

    manifest = BuildManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    if not allow_unvalidated and (
        not manifest.validation_passed or manifest.missing_native_checks()
    ):
        raise DeployError(
            "Build manifest is unvalidated because one or more build-time checks were skipped. "
            "Re-run 'victor build' with local tools, Podman, or Docker, "
            "or pass --allow-unvalidated."
        )
    if any(v.status == "fail" for v in manifest.validations):
        raise DeployError("Build manifest contains failed validations; refusing to deploy.")

    if inventory is not None and (manifest.config_sha256 or manifest.inventory_sha256):
        cfg_hash, inv_hash = compute_build_input_hashes(config, inventory)
        if manifest.config_sha256 and cfg_hash != manifest.config_sha256:
            raise DeployError(
                "Build manifest is stale: victor.yaml changed since build. Re-run 'victor build'."
            )
        if manifest.inventory_sha256 and inv_hash != manifest.inventory_sha256:
            raise DeployError(
                "Build manifest is stale: inventory/*.yaml changed since build. "
                "Re-run 'victor build'."
            )

    targets: dict[str, list[tuple[str, bytes]]] = {}
    for entry in manifest.files:
        if server_filter is not None and entry.server != server_filter:
            continue
        if entry.server not in config.servers:
            continue
        local_file = generated_dir / entry.local_rel_path
        if not local_file.is_file():
            raise DeployError(f"Generated file listed in manifest missing: {local_file}")
        data = local_file.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != entry.sha256:
            raise DeployError(
                f"SHA-256 mismatch for {local_file} "
                f"(expected {entry.sha256[:12]}, got {actual_sha[:12]}). Re-run 'victor build'."
            )
        targets.setdefault(entry.server, []).append((entry.remote_path, data))

    if not targets:
        raise DeployError(
            f"No generated configs found under {generated_dir}. Run 'victor build' first."
        )

    ddns_zones = list(manifest.ddns_zones)
    if not ddns_zones and config.network.ddns_zones:
        ddns_zones = [z.rstrip(".") for z in config.network.ddns_zones]
        ddns_zones.extend(rev for rev, _ in reverse_subnets_for_cidr(config.network.subnet_cidr))

    managed = (
        {n.lower() for n in manifest.managed_hostnames} if manifest.managed_hostnames else None
    )
    return targets, ddns_zones, dict(manifest.serials), managed, dict(manifest.zone_files)


def _ordered_server_names(config: VictorConfig, selected: set[str]) -> list[str]:
    """Deploy secondary servers before primary per ADR 0003."""
    secondaries = [
        name for name, cfg in config.servers.items() if name in selected and cfg.role == "secondary"
    ]
    primaries = [
        name for name, cfg in config.servers.items() if name in selected and cfg.role == "primary"
    ]
    return secondaries + primaries


def _find_soa_serial_span(zone_text: str) -> tuple[int, int] | None:
    """Locate the exact `(start, end)` character span of the SOA record's serial token."""
    tokens: list[tuple[int, int, str]] = []
    i = 0
    n = len(zone_text)
    while i < n:
        ch = zone_text[i]
        if ch.isspace() or ch in ("(", ")"):
            i += 1
            continue
        if ch == ";":
            nl = zone_text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if zone_text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if zone_text[i] == '"':
                    i += 1
                    break
                i += 1
            tokens.append((start, i, zone_text[start:i]))
            continue
        start = i
        while i < n and not zone_text[i].isspace() and zone_text[i] not in ("(", ")", ";", '"'):
            i += 1
        tokens.append((start, i, zone_text[start:i]))

    for idx, (_, _, val) in enumerate(tokens):
        if val.upper() == "SOA" and idx + 3 < len(tokens):
            serial_start, serial_end, serial_val = tokens[idx + 3]
            if serial_val.isdigit():
                return serial_start, serial_end
    return None


def _make_remote_file_loader(transport: RemoteTransport) -> FileLoader:
    """Create a read-only FileLoader resolving paths via the live SSH transport."""

    def _load(remote_path: str) -> str | None:
        if not transport.file_exists(remote_path):
            return None
        return transport.read_bytes(remote_path).decode("utf-8", errors="replace")

    return _load


def _resolve_live_named_directory(
    *,
    srv_name: str,
    srv_cfg: ServerConfig,
    transport: RemoteTransport,
    remote_loader: FileLoader,
    preview_live_files: dict[tuple[str, str], bytes],
) -> str:
    """Return `options.directory` from live `named.conf`, falling back to `paths.named_data_dir`."""
    cached = preview_live_files.get((srv_name, srv_cfg.paths.named_conf))
    named_text: str | None = None
    if cached is not None:
        named_text = cached.decode("utf-8", errors="replace")
    elif transport.file_exists(srv_cfg.paths.named_conf):
        named_text = transport.read_bytes(srv_cfg.paths.named_conf).decode(
            "utf-8", errors="replace"
        )
    if named_text is None:
        return srv_cfg.paths.named_data_dir
    parsed = parse_named_conf(
        named_text,
        source_path=srv_cfg.paths.named_conf,
        file_loader=remote_loader,
    )
    return parsed.directory or srv_cfg.paths.named_data_dir


def _bump_zone_soa_serial(
    zone_text: str,
    *,
    origin: str,
    min_serial: int,
    source_path: str | None = None,
    directory: str | None = None,
    file_loader: FileLoader | None = None,
) -> str:
    """Bump the SOA record's serial token (never header comments) to at least `min_serial`."""
    parsed = parse_zone_file(
        zone_text,
        origin=origin,
        source_path=source_path,
        directory=directory,
        file_loader=file_loader,
    )
    if parsed.soa is None or parsed.soa.serial >= min_serial:
        return zone_text
    span = _find_soa_serial_span(zone_text)
    if span is None:
        return zone_text
    start, end = span
    return f"{zone_text[:start]}{min_serial}{zone_text[end:]}"


def _zone_content_differs_from_live(
    generated_text: str,
    live_text: str,
    *,
    zone_name: str,
    live_source_path: str | None = None,
    directory: str | None = None,
    live_file_loader: FileLoader | None = None,
) -> bool:
    """Return True if zone SOA fields (excluding serial) or resource records differ."""
    gen_parsed = parse_zone_file(generated_text, origin=zone_name)
    live_parsed = parse_zone_file(
        live_text,
        origin=zone_name,
        source_path=live_source_path,
        directory=directory,
        file_loader=live_file_loader,
    )
    if gen_parsed.soa is None or live_parsed.soa is None:
        return generated_text != live_text
    gen_soa = (
        gen_parsed.soa.mname.lower(),
        gen_parsed.soa.rname.lower(),
        gen_parsed.soa.refresh,
        gen_parsed.soa.retry,
        gen_parsed.soa.expire,
        gen_parsed.soa.minimum,
    )
    live_soa = (
        live_parsed.soa.mname.lower(),
        live_parsed.soa.rname.lower(),
        live_parsed.soa.refresh,
        live_parsed.soa.retry,
        live_parsed.soa.expire,
        live_parsed.soa.minimum,
    )
    if gen_soa != live_soa:
        return True
    gen_recs = sorted((r.fqdn.lower(), r.ttl, r.rtype.upper(), r.rdata) for r in gen_parsed.records)
    live_recs = sorted(
        (r.fqdn.lower(), r.ttl, r.rtype.upper(), r.rdata) for r in live_parsed.records
    )
    return gen_recs != live_recs


def _ensure_live_zone_serial(
    *,
    generated_text: str,
    live_text: str,
    zone_name: str,
    live_source_path: str | None = None,
    directory: str | None = None,
    live_file_loader: FileLoader | None = None,
) -> tuple[str, int, bool]:
    """Ensure a modified non-DDNS primary zone's serial exceeds the live serial."""
    gen_parsed = parse_zone_file(generated_text, origin=zone_name)
    live_parsed = parse_zone_file(
        live_text,
        origin=zone_name,
        source_path=live_source_path,
        directory=directory,
        file_loader=live_file_loader,
    )
    gen_serial = gen_parsed.soa.serial if gen_parsed.soa else 1
    live_serial = live_parsed.soa.serial if live_parsed.soa else 0

    if not _zone_content_differs_from_live(
        generated_text,
        live_text,
        zone_name=zone_name,
        live_source_path=live_source_path,
        directory=directory,
        live_file_loader=live_file_loader,
    ):
        # Preserve live serial & avoid spurious reloads if only comment/serial differs.
        if live_serial >= gen_serial:
            return live_text, live_serial, False
        return generated_text, gen_serial, True

    new_serial = max(gen_serial, live_serial + 1) if live_serial >= gen_serial else gen_serial
    updated = _bump_zone_soa_serial(generated_text, origin=zone_name, min_serial=new_serial)
    return updated, new_serial, True


def _splice_live_ddns_and_serial(
    *,
    generated_text: str,
    live_frozen_text: str,
    zone_name: str,
    managed_hostnames: set[str],
    live_source_path: str | None = None,
    directory: str | None = None,
    live_file_loader: FileLoader | None = None,
) -> tuple[str, int, int]:
    """Ensure generated zone preserves live frozen DHCID records and bumps SOA serial."""
    gen_parsed = parse_zone_file(generated_text, origin=zone_name)
    live_parsed = parse_zone_file(
        live_frozen_text,
        origin=zone_name,
        source_path=live_source_path,
        directory=directory,
        file_loader=live_file_loader,
    )
    gen_serial = gen_parsed.soa.serial if gen_parsed.soa else 1
    live_serial = live_parsed.soa.serial if live_parsed.soa else 0

    new_serial = max(gen_serial, live_serial + 1) if live_serial >= gen_serial else gen_serial
    updated = _bump_zone_soa_serial(generated_text, origin=zone_name, min_serial=new_serial)

    existing_dhcid = {r.fqdn for r in gen_parsed.records if r.rtype == "DHCID"}
    live_records = extract_preserved_ddns_records(
        live_frozen_text,
        origin=zone_name,
        managed_hostnames=managed_hostnames,
        source_path=live_source_path,
        directory=directory,
        file_loader=live_file_loader,
    )
    extra_lines = [
        f"{rec.owner:<24} {(rec.ttl + ' ') if rec.ttl else ''}IN {rec.rtype:<5} {rec.rdata}"
        for rec in live_records
        if rec.fqdn not in existing_dhcid
    ]
    if extra_lines:
        if not updated.endswith("\n"):
            updated += "\n"
        updated += "\n; Live DDNS records preserved during deploy (ADR 0002)\n"
        updated += "\n".join(extra_lines) + "\n"

    return updated, len(extra_lines), new_serial


def _compute_unified_diff(
    *,
    server: str,
    remote_path: str,
    existing_bytes: bytes | None,
    new_bytes: bytes,
) -> FileDiff:
    if existing_bytes is None:
        old_lines: list[str] = []
        is_new = True
    else:
        old_lines = existing_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
        is_new = False

    new_lines = new_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
    changed = existing_bytes != new_bytes
    diff_text = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"{server}:{remote_path} (live)",
            tofile=f"{server}:{remote_path} (generated)",
        )
    )
    return FileDiff(
        server=server,
        remote_path=remote_path,
        changed=changed,
        is_new=is_new,
        unified_diff=diff_text,
    )


def _create_remote_stage_dir(transport: RemoteTransport, deploy_id: str) -> str:
    res = transport.run("mktemp -d /tmp/victor-stage.XXXXXX")
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip().splitlines()[-1]
    detail = (res.stderr or res.stdout).strip() or f"exit {res.returncode}"
    raise DeployError(f"Failed to create remote staging directory with mktemp: {detail}")


def _collect_staged_key_includes(
    payloads: list[tuple[str, bytes]], named_conf_path: str
) -> list[str]:
    """Extract all `include` key paths referenced by staged BIND9 config files."""
    by_path: dict[str, str] = {}
    for remote_path, content_bytes in payloads:
        if remote_path == named_conf_path or remote_path.endswith(".conf"):
            by_path[remote_path] = content_bytes.decode("utf-8", errors="replace")
    named_text = by_path.get(named_conf_path)
    if named_text is None:
        return []
    parsed = parse_named_conf(
        named_text,
        source_path=named_conf_path,
        file_loader=lambda p: by_path.get(p),
    )
    return list(dict.fromkeys(parsed.key_includes))


def _run_remote_validation(
    *,
    transport: RemoteTransport,
    server_cfg: ServerConfig,
    stage_dir: str,
    zone_files: list[tuple[str, str]],
    extra_key_paths: list[str] | None = None,
) -> None:
    """Validate staged configs on the target server before swapping live files."""
    inc_dir = server_cfg.paths.named_include_dir
    stage_inc = posixpath.join(stage_dir, inc_dir.lstrip("/"))
    data_rel = server_cfg.paths.named_data_dir.lstrip("/")
    stage_master = posixpath.join(stage_dir, data_rel, "master")
    stage_slave = posixpath.join(stage_dir, data_rel, "slave")
    extra_copy_cmds: list[str] = []
    for key_path in extra_key_paths or []:
        staged_key = posixpath.join(stage_dir, key_path.lstrip("/"))
        staged_key_dir = posixpath.dirname(staged_key)
        key_q = shlex.quote(key_path)
        extra_copy_cmds.append(
            f"( [ -f {key_q} ] && mkdir -p {shlex.quote(staged_key_dir)} "
            f"&& cp -f {key_q} {shlex.quote(staged_key)} || true )"
        )
    extra_suffix = (" && " + " && ".join(extra_copy_cmds)) if extra_copy_cmds else ""
    transport.run(
        f"mkdir -p {shlex.quote(stage_inc)} {shlex.quote(stage_master)} "
        f"{shlex.quote(stage_slave)} && "
        f"(cp -f {shlex.quote(inc_dir)}/*.key {shlex.quote(stage_inc)}/ 2>/dev/null || true)"
        f"{extra_suffix}",
        sudo=True,
    )

    nc_res = transport.run(
        f"named-checkconf -t {shlex.quote(stage_dir)} {shlex.quote(server_cfg.paths.named_conf)}",
        sudo=True,
    )
    if nc_res.returncode != 0:
        detail = (nc_res.stderr or nc_res.stdout).strip() or f"exit {nc_res.returncode}"
        raise DeployError(f"Remote named-checkconf failed: {detail}")

    if server_cfg.role == "primary":
        for zone_origin, remote_zone_path in zone_files:
            staged_zone = posixpath.join(stage_dir, remote_zone_path.lstrip("/"))
            cz_res = transport.run(
                f"named-checkzone {shlex.quote(zone_origin)} {shlex.quote(staged_zone)}",
                sudo=True,
            )
            if cz_res.returncode != 0:
                detail = (cz_res.stderr or cz_res.stdout).strip() or f"exit {cz_res.returncode}"
                raise DeployError(f"Remote named-checkzone '{zone_origin}' failed: {detail}")

    staged_dhcpd = posixpath.join(stage_dir, server_cfg.paths.dhcpd_conf.lstrip("/"))
    dt_res = transport.run(f"dhcpd -t -cf {shlex.quote(staged_dhcpd)}", sudo=True)
    if dt_res.returncode != 0:
        detail = (dt_res.stderr or dt_res.stdout).strip() or f"exit {dt_res.returncode}"
        raise DeployError(f"Remote dhcpd -t failed: {detail}")


def _run_smoke_checks(
    *,
    transport: RemoteTransport,
    server_name: str,
    server_cfg: ServerConfig,
    config: VictorConfig,
    smoke_zones: list[str],
    smoke_domain: str,
    expected_serials: dict[str, int],
    secondary_retry_delays: tuple[float, ...] = (0.5, 1.0, 2.0, 3.0, 4.0),
) -> list[SmokeCheckResult]:
    checks: list[SmokeCheckResult] = []

    svc_res = transport.run(
        f"systemctl is-active {shlex.quote(server_cfg.paths.named_service)} "
        f"{shlex.quote(server_cfg.paths.dhcpd_service)}",
        sudo=True,
    )
    lines = [ln.strip() for ln in svc_res.stdout.splitlines() if ln.strip()]
    svc_ok = svc_res.returncode == 0 and len(lines) >= 2 and all(ln == "active" for ln in lines)
    checks.append(
        SmokeCheckResult(
            server=server_name,
            check="systemd.services",
            passed=svc_ok,
            detail=", ".join(lines)
            if lines
            else (svc_res.stderr.strip() or f"exit {svc_res.returncode}"),
        )
    )

    delays: tuple[float, ...] = (
        (0.0, *secondary_retry_delays) if server_cfg.role == "secondary" else (0.0,)
    )
    for domain in smoke_zones:
        soa_res = CommandResult("", 1, "", "")
        soa_ok = False
        for delay in delays:
            if delay > 0:
                time.sleep(delay)
            soa_res = transport.run(
                f"dig @127.0.0.1 {shlex.quote(domain)} SOA "
                "+norecurse +noall +comments +answer +time=2 +tries=1"
            )
            expected = expected_serials.get(domain)
            authoritative = re.search(r"^;; flags: [^;]*\baa\b", soa_res.stdout, re.MULTILINE)
            serials = {
                int(fields[6])
                for line in soa_res.stdout.splitlines()
                if len(fields := line.split()) == 11
                and fields[0].lower().rstrip(".") == domain.lower().rstrip(".")
                and fields[2:4] == ["IN", "SOA"]
                and fields[6].isascii()
                and fields[6].isdigit()
            }
            soa_ok = (
                soa_res.returncode == 0
                and authoritative is not None
                and len(serials) == 1
                # Inline signing can advance the served serial beyond the unsigned file.
                and (expected is None or (next(iter(serials)) - expected) % (1 << 32) < (1 << 31))
            )
            if soa_ok:
                break
        checks.append(
            SmokeCheckResult(
                server=server_name,
                check=f"dig.soa.{domain}",
                passed=soa_ok,
                detail=soa_res.stdout.strip()
                or soa_res.stderr.strip()
                or f"exit {soa_res.returncode}",
            )
        )

    fwd_res = transport.run(
        f"dig @127.0.0.1 {shlex.quote(smoke_domain)} NS +short +time=3 +tries=1"
    )
    fwd_ok = fwd_res.returncode == 0 and bool(fwd_res.stdout.strip())
    checks.append(
        SmokeCheckResult(
            server=server_name,
            check=f"dig.adguard_forward.{smoke_domain}",
            passed=fwd_ok,
            detail=(
                fwd_res.stdout.strip().splitlines()[0]
                if fwd_res.stdout.strip()
                else (fwd_res.stderr.strip() or f"exit {fwd_res.returncode}")
            ),
        )
    )
    return checks


def _safe_remote_run(
    transport: RemoteTransport,
    command: str,
    *,
    sudo: bool,
    warnings: list[str],
    context: str,
) -> CommandResult | None:
    """Run a remote command during rollback/cleanup without letting one failure abort the rest."""
    try:
        return transport.run(command, sudo=sudo)
    except (OSError, paramiko.SSHException) as exc:
        warnings.append(f"{context} error: {exc}")
        return None


def _rollback_server(
    *,
    transport: RemoteTransport,
    server_cfg: ServerConfig,
    backup_dir: str,
    stage_dir: str,
    backed_up_paths: list[str],
    created_paths: list[str],
    frozen_zones: list[str],
    thawed_zones: list[str],
    deployed_serials: dict[str, int],
    result: ServerDeployResult,
    zone_files: dict[str, str] | None = None,
) -> None:
    """Re-freeze DDNS zones, restore backups (bumping serial if needed), thaw, and reload."""
    rollback_ok = True
    unsafe_zones: set[str] = set()

    # Re-freeze any DDNS zones that were already thawed before restoring zone files (ADR 0002).
    if server_cfg.role == "primary":
        for zone in thawed_zones:
            if zone not in frozen_zones:
                fr_res = _safe_remote_run(
                    transport,
                    f"rndc freeze {shlex.quote(zone)}",
                    sudo=True,
                    warnings=result.warnings,
                    context=f"Rollback rndc freeze '{zone}'",
                )
                if fr_res is not None and fr_res.returncode == 0:
                    frozen_zones.append(zone)
                else:
                    rollback_ok = False
                    unsafe_zones.add(zone)
                    if fr_res is not None:
                        result.warnings.append(
                            f"Rollback rndc freeze '{zone}' failed: {fr_res.stderr.strip()}"
                        )

    protected_paths = {
        path
        for path in (*backed_up_paths, *created_paths)
        if _zone_origin_from_path(path, zone_files) in unsafe_zones
    }
    for path in sorted(protected_paths):
        result.warnings.append(
            f"Rollback left {path} in place because its zone could not be frozen."
        )

    for remote_path in backed_up_paths:
        if remote_path in protected_paths:
            continue
        backup_file = posixpath.join(backup_dir, remote_path.lstrip("/"))
        rollback_origin = _zone_origin_from_path(remote_path, zone_files)
        if server_cfg.role == "primary" and rollback_origin is not None:
            zone_origin = rollback_origin
            deployed_ser = deployed_serials.get(zone_origin, 0)
            if deployed_ser > 0:
                try:
                    if transport.file_exists(backup_file):
                        raw_backup = transport.read_bytes(backup_file).decode(
                            "utf-8", errors="replace"
                        )
                        bumped = _bump_zone_soa_serial(
                            raw_backup, origin=zone_origin, min_serial=deployed_ser + 1
                        )
                        if bumped != raw_backup:
                            staged_restore = posixpath.join(
                                stage_dir, "rollback", remote_path.lstrip("/")
                            )
                            transport.write_bytes(staged_restore, bumped.encode("utf-8"))
                            cp_res = _safe_remote_run(
                                transport,
                                f"cp {shlex.quote(staged_restore)} {shlex.quote(remote_path)}",
                                sudo=True,
                                warnings=result.warnings,
                                context=f"Rollback restore {remote_path}",
                            )
                            if cp_res is None or cp_res.returncode != 0:
                                rollback_ok = False
                                if cp_res is not None:
                                    result.warnings.append(
                                        f"Rollback restore failed for {remote_path}: "
                                        f"{cp_res.stderr.strip()}"
                                    )
                            continue
                except (OSError, paramiko.SSHException) as exc:
                    result.warnings.append(
                        f"Rollback serial-bump skipped for {remote_path}: {exc}; "
                        "falling back to cp."
                    )

        cp_res = _safe_remote_run(
            transport,
            f"cp -p {shlex.quote(backup_file)} {shlex.quote(remote_path)}",
            sudo=True,
            warnings=result.warnings,
            context=f"Rollback copy {remote_path}",
        )
        if cp_res is None or cp_res.returncode != 0:
            rollback_ok = False
            if cp_res is not None:
                result.warnings.append(
                    f"Rollback copy failed for {remote_path}: {cp_res.stderr.strip()}"
                )

    for created in created_paths:
        if created in protected_paths:
            continue
        rm_res = _safe_remote_run(
            transport,
            f"rm -f {shlex.quote(created)}",
            sudo=True,
            warnings=result.warnings,
            context=f"Rollback cleanup {created}",
        )
        if rm_res is None or rm_res.returncode != 0:
            rollback_ok = False
            if rm_res is not None:
                result.warnings.append(
                    f"Rollback cleanup failed for {created}: {rm_res.stderr.strip()}"
                )

    for zone in list(reversed(frozen_zones)):
        th_res = _safe_remote_run(
            transport,
            f"rndc thaw {shlex.quote(zone)}",
            sudo=True,
            warnings=result.warnings,
            context=f"Rollback rndc thaw '{zone}'",
        )
        if th_res is None or th_res.returncode != 0:
            rollback_ok = False
            if th_res is not None:
                result.warnings.append(
                    f"Rollback rndc thaw '{zone}' failed: {th_res.stderr.strip()}"
                )
        else:
            frozen_zones.remove(zone)

    n_res = _safe_remote_run(
        transport,
        f"systemctl reload-or-restart {shlex.quote(server_cfg.paths.named_service)}",
        sudo=True,
        warnings=result.warnings,
        context=f"Rollback reload {server_cfg.paths.named_service}",
    )
    if n_res is None or n_res.returncode != 0:
        rollback_ok = False
        if n_res is not None:
            result.warnings.append(
                f"Rollback reload failed for {server_cfg.paths.named_service}: "
                f"{n_res.stderr.strip()}"
            )

    d_res = _safe_remote_run(
        transport,
        f"systemctl restart {shlex.quote(server_cfg.paths.dhcpd_service)}",
        sudo=True,
        warnings=result.warnings,
        context=f"Rollback restart {server_cfg.paths.dhcpd_service}",
    )
    if d_res is None or d_res.returncode != 0:
        rollback_ok = False
        if d_res is not None:
            result.warnings.append(
                f"Rollback restart failed for {server_cfg.paths.dhcpd_service}: "
                f"{d_res.stderr.strip()}"
            )

    result.rolled_back = rollback_ok


def _preview_server_targets(
    *,
    srv_name: str,
    srv_cfg: ServerConfig,
    transport: RemoteTransport,
    target_files: list[tuple[str, bytes]],
    ddns_zones: list[str],
    freeze_ddns: bool,
    managed_hostnames: set[str],
    deployed_serials: dict[str, int],
    preview_live_files: dict[tuple[str, str], bytes],
    srv_res: ServerDeployResult,
    report: DeployReport,
    zone_files: dict[str, str] | None = None,
) -> list[tuple[str, bytes]]:
    """Connect read-only, resolve live serial/DDNS updates, and append unified diffs."""
    srv_files: list[tuple[str, bytes]] = []
    remote_loader = _make_remote_file_loader(transport)
    live_named_dir: str | None = None
    for remote_path, content_bytes in target_files:
        existing: bytes | None = None
        if transport.file_exists(remote_path):
            existing = transport.read_bytes(remote_path)
            preview_live_files[(srv_name, remote_path)] = existing

        preview_origin = _zone_origin_from_path(remote_path, zone_files)
        if srv_cfg.role == "primary" and existing is not None and preview_origin is not None:
            zone_origin = preview_origin
            live_text = existing.decode("utf-8", errors="replace")
            if live_named_dir is None and "$include" in live_text.lower():
                live_named_dir = _resolve_live_named_directory(
                    srv_name=srv_name,
                    srv_cfg=srv_cfg,
                    transport=transport,
                    remote_loader=remote_loader,
                    preview_live_files=preview_live_files,
                )
            eff_dir = live_named_dir or srv_cfg.paths.named_data_dir
            if zone_origin in ddns_zones:
                spliced, added_cnt, new_serial = _splice_live_ddns_and_serial(
                    generated_text=content_bytes.decode("utf-8"),
                    live_frozen_text=live_text,
                    zone_name=zone_origin,
                    managed_hostnames=managed_hostnames,
                    live_source_path=remote_path,
                    directory=eff_dir,
                    live_file_loader=remote_loader,
                )
                content_bytes = spliced.encode("utf-8")
                deployed_serials[zone_origin] = new_serial
                if added_cnt > 0:
                    srv_res.warnings.append(
                        f"Preserved {added_cnt} live DDNS record(s) in '{zone_origin}'."
                    )
                if not freeze_ddns:
                    srv_res.warnings.append(
                        f"DANGER (--no-freeze): deploying DDNS zone '{zone_origin}' "
                        "without rndc freeze/thaw; uncommitted .jnl leases may be lost "
                        "and BIND's journal can desynchronize."
                    )
            else:
                bumped_text, new_serial, changed_live = _ensure_live_zone_serial(
                    generated_text=content_bytes.decode("utf-8"),
                    live_text=live_text,
                    zone_name=zone_origin,
                    live_source_path=remote_path,
                    directory=eff_dir,
                    live_file_loader=remote_loader,
                )
                content_bytes = bumped_text.encode("utf-8") if changed_live else existing
                deployed_serials[zone_origin] = new_serial

        diff = _compute_unified_diff(
            server=srv_name,
            remote_path=remote_path,
            existing_bytes=existing,
            new_bytes=content_bytes,
        )
        report.diffs.append(diff)
        if diff.changed:
            srv_res.files_changed += 1
        else:
            srv_res.files_unchanged += 1
        srv_files.append((remote_path, content_bytes))
    return srv_files


def _freeze_and_refresh_primary(
    *,
    srv_name: str,
    srv_cfg: ServerConfig,
    transport: RemoteTransport,
    ddns_zones: list[str],
    freeze_ddns: bool,
    auto_approve: bool,
    confirm_callback: ConfirmCallback | None,
    raw_targets: list[tuple[str, bytes]],
    current_payloads: list[tuple[str, bytes]],
    preview_live_files: dict[tuple[str, str], bytes],
    managed_hostnames: set[str],
    deployed_serials: dict[str, int],
    srv_res: ServerDeployResult,
    frozen_zones: list[str],
    zone_files: dict[str, str] | None = None,
) -> tuple[list[tuple[str, bytes]], bool]:
    """Freeze DDNS zones and re-splice if live files drifted since Phase 1 preview."""
    if freeze_ddns and srv_cfg.role == "primary":
        for zone in ddns_zones:
            fr_res = transport.run(f"rndc freeze {shlex.quote(zone)}", sudo=True)
            if fr_res.returncode == 0:
                frozen_zones.append(zone)
            else:
                detail = (fr_res.stderr or fr_res.stdout).strip() or f"exit {fr_res.returncode}"
                had_live_file = any(
                    _zone_origin_from_path(path, zone_files) == zone
                    and (srv_name, path) in preview_live_files
                    for path, _ in raw_targets
                )
                missing_zone = detail.lower() == "rndc: 'freeze' failed: not found"
                if had_live_file or not missing_zone:
                    raise DeployError(f"[{srv_name}] Failed to freeze DDNS zone '{zone}': {detail}")
        srv_res.frozen_zones = list(frozen_zones)

    if srv_cfg.role != "primary" or not frozen_zones:
        return current_payloads, True

    refreshed_payloads: list[tuple[str, bytes]] = []
    updated_diffs: list[FileDiff] = []
    raw_target_map = dict(raw_targets)
    remote_loader = _make_remote_file_loader(transport)
    live_named_dir: str | None = None
    for remote_path, content_bytes in current_payloads:
        refresh_origin = _zone_origin_from_path(remote_path, zone_files)
        if refresh_origin is not None and transport.file_exists(remote_path):
            zone_origin = refresh_origin
            if zone_origin in frozen_zones:
                live_bytes = transport.read_bytes(remote_path)
                if live_bytes != preview_live_files.get((srv_name, remote_path)):
                    base_bytes = raw_target_map.get(remote_path, content_bytes)
                    live_text = live_bytes.decode("utf-8", errors="replace")
                    if live_named_dir is None and "$include" in live_text.lower():
                        live_named_dir = _resolve_live_named_directory(
                            srv_name=srv_name,
                            srv_cfg=srv_cfg,
                            transport=transport,
                            remote_loader=remote_loader,
                            preview_live_files=preview_live_files,
                        )
                    spliced, added_cnt, new_serial = _splice_live_ddns_and_serial(
                        generated_text=base_bytes.decode("utf-8"),
                        live_frozen_text=live_text,
                        zone_name=zone_origin,
                        managed_hostnames=managed_hostnames,
                        live_source_path=remote_path,
                        directory=live_named_dir or srv_cfg.paths.named_data_dir,
                        live_file_loader=remote_loader,
                    )
                    new_content = spliced.encode("utf-8")
                    deployed_serials[zone_origin] = new_serial
                    if new_content != content_bytes:
                        content_bytes = new_content
                        updated_diffs.append(
                            _compute_unified_diff(
                                server=srv_name,
                                remote_path=remote_path,
                                existing_bytes=live_bytes,
                                new_bytes=content_bytes,
                            )
                        )
                        if added_cnt > 0:
                            srv_res.warnings.append(
                                f"Refreshed {added_cnt} frozen DDNS record(s) in '{zone_origin}'."
                            )
        refreshed_payloads.append((remote_path, content_bytes))

    approved = True
    if updated_diffs and not auto_approve and confirm_callback is not None:
        approved = confirm_callback(updated_diffs)
    return refreshed_payloads, approved


def _backup_stage_and_validate_server(
    *,
    srv_name: str,
    srv_cfg: ServerConfig,
    transport: RemoteTransport,
    deploy_id: str,
    stage_dir: str,
    payloads: list[tuple[str, bytes]],
    srv_res: ServerDeployResult,
    zone_files: dict[str, str] | None = None,
) -> tuple[str, list[str], list[str]]:
    """Back up live files/keys, upload staged configs, and run remote validators."""
    backup_dir = f"/var/backups/victor/{deploy_id}"
    srv_res.backup_dir = backup_dir

    backed_up: list[str] = []
    created: list[str] = []
    backup_candidates = [rp for rp, _ in payloads]
    if srv_cfg.paths.dhcpd_sysconfig not in backup_candidates:
        backup_candidates.append(srv_cfg.paths.dhcpd_sysconfig)

    for remote_path in backup_candidates:
        try:
            exists = transport.file_exists(remote_path)
        except (OSError, paramiko.SSHException) as exc:
            raise DeployError(
                f"[{srv_name}] Failed to check {remote_path} before backup: {exc}"
            ) from exc
        if exists:
            dest = posixpath.join(backup_dir, remote_path.lstrip("/"))
            dest_dir = posixpath.dirname(dest)
            cp_res = transport.run(
                f"mkdir -p {shlex.quote(dest_dir)} && "
                f"cp -p {shlex.quote(remote_path)} {shlex.quote(dest)}",
                sudo=True,
            )
            if cp_res.returncode != 0:
                raise DeployError(
                    f"[{srv_name}] Backup failed for {remote_path}: {cp_res.stderr.strip()}"
                )
            backed_up.append(remote_path)
        elif remote_path != srv_cfg.paths.dhcpd_sysconfig:
            created.append(remote_path)

    if srv_cfg.role == "primary":
        key_bak_dir = posixpath.join(backup_dir, "keys")
        dir_res = transport.run(
            f"mkdir -p {shlex.quote(key_bak_dir)} && chmod 700 {shlex.quote(key_bak_dir)}",
            sudo=True,
        )
        if dir_res.returncode != 0:
            detail = (dir_res.stderr or dir_res.stdout).strip() or f"exit {dir_res.returncode}"
            srv_res.warnings.append(
                f"Could not create key backup directory {key_bak_dir}: {detail}"
            )
        else:
            data_dir_q = shlex.quote(srv_cfg.paths.named_data_dir)
            inc_dir_q = shlex.quote(srv_cfg.paths.named_include_dir)
            bak_dir_q = shlex.quote(key_bak_dir)
            cp_res = transport.run(
                f"for f in {data_dir_q}/K*.private {data_dir_q}/K*.key "
                f"{data_dir_q}/K*.state {data_dir_q}/dsset-* "
                f"{inc_dir_q}/*.key /etc/rndc.key; do "
                f'[ -e "$f" ] || continue; cp -p "$f" {bak_dir_q}/ || exit 1; done; true',
                sudo=True,
            )
            if cp_res.returncode != 0:
                detail = (cp_res.stderr or cp_res.stdout).strip() or f"exit {cp_res.returncode}"
                srv_res.warnings.append(f"Primary key backup failed in {key_bak_dir}: {detail}")

    staged_zones: list[tuple[str, str]] = []
    for remote_path, data in payloads:
        staged_path = posixpath.join(stage_dir, remote_path.lstrip("/"))
        transport.write_bytes(staged_path, data)
        staged_origin = _zone_origin_from_path(remote_path, zone_files)
        if staged_origin is not None:
            staged_zones.append((staged_origin, remote_path))

    _run_remote_validation(
        transport=transport,
        server_cfg=srv_cfg,
        stage_dir=stage_dir,
        zone_files=staged_zones,
        extra_key_paths=_collect_staged_key_includes(payloads, srv_cfg.paths.named_conf),
    )
    srv_res.validated = True
    return backup_dir, backed_up, created


def _swap_thaw_and_reload_server(
    *,
    srv_name: str,
    srv_cfg: ServerConfig,
    transport: RemoteTransport,
    stage_dir: str,
    payloads: list[tuple[str, bytes]],
    frozen: list[str],
    thawed: list[str],
    srv_res: ServerDeployResult,
) -> None:
    """Copy staged files live, thaw DDNS zones, and reload named/dhcpd."""
    for remote_path, _ in payloads:
        staged_path = posixpath.join(stage_dir, remote_path.lstrip("/"))
        parent = posixpath.dirname(remote_path)
        swap_res = transport.run(
            f"mkdir -p {shlex.quote(parent)} && "
            f"cp {shlex.quote(staged_path)} {shlex.quote(remote_path)}",
            sudo=True,
        )
        if swap_res.returncode != 0:
            raise RuntimeError(
                f"[{srv_name}] Failed to swap {remote_path}: {swap_res.stderr.strip()}"
            )
    srv_res.swapped = True

    for zone in list(reversed(frozen)):
        thaw_res = transport.run(f"rndc thaw {shlex.quote(zone)}", sudo=True)
        if thaw_res.returncode != 0:
            raise RuntimeError(
                f"[{srv_name}] Failed to thaw zone '{zone}': {thaw_res.stderr.strip()}"
            )
        frozen.remove(zone)
        thawed.append(zone)

    named_reload = transport.run(
        f"systemctl reload-or-restart {shlex.quote(srv_cfg.paths.named_service)}",
        sudo=True,
    )
    if named_reload.returncode != 0:
        raise RuntimeError(
            f"[{srv_name}] Failed to reload {srv_cfg.paths.named_service}: "
            f"{(named_reload.stderr or named_reload.stdout).strip()}"
        )

    dhcpd_restart = transport.run(
        f"systemctl restart {shlex.quote(srv_cfg.paths.dhcpd_service)}",
        sudo=True,
    )
    if dhcpd_restart.returncode != 0:
        raise RuntimeError(
            f"[{srv_name}] Failed to restart {srv_cfg.paths.dhcpd_service}: "
            f"{(dhcpd_restart.stderr or dhcpd_restart.stdout).strip()}"
        )
    srv_res.reloaded = True


def deploy_workspace(
    config: VictorConfig,
    *,
    base_dir: Path,
    generated_dir: Path | None = None,
    server_filter: str | None = None,
    dry_run: bool = False,
    auto_approve: bool = False,
    freeze_ddns: bool = True,
    force_reload: bool = False,
    allow_unvalidated: bool = False,
    smoke_domain: str = ".",
    backup_retention: int = 10,
    confirm_callback: ConfirmCallback | None = None,
    transport_factory: TransportFactory | None = None,
    now: datetime | None = None,
) -> DeployReport:
    """Deploy staged BIND9 and ISC DHCP configs with automatic rollback."""
    gen_root = generated_dir or (base_dir / config.workspace.generated_dir)
    inv_dir = inventory_dir_path(config, base_dir)
    loaded_inv = load_inventory(inv_dir) if inventory_exists(inv_dir) else None
    (
        targets,
        ddns_zones,
        deployed_serials,
        manifest_managed,
        zone_files,
    ) = _load_verified_manifest_targets(
        config,
        generated_dir=gen_root,
        server_filter=server_filter,
        allow_unvalidated=allow_unvalidated,
        inventory=loaded_inv,
    )
    base_deploy_id = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    report = DeployReport(deploy_id=base_deploy_id, dry_run=dry_run)

    managed_hostnames: set[str] = set()
    if manifest_managed is not None:
        managed_hostnames = manifest_managed
    elif loaded_inv is not None:
        for h in loaded_inv.hosts:
            if h.status != "retired" and h.mode in ("static", "reserved"):
                managed_hostnames.add(h.hostname.lower())
                managed_hostnames.update(a.lower() for a in h.aliases)

    factory: TransportFactory = transport_factory or ParamikoTransport
    ordered_names = _ordered_server_names(config, set(targets))
    transports: dict[str, RemoteTransport] = {}
    locked_servers: list[str] = []
    frozen_by_server: dict[str, list[str]] = {}
    thawed_by_server: dict[str, list[str]] = {}
    backups_by_server: dict[str, tuple[str, list[str], list[str]]] = {}
    stage_dirs: dict[str, str] = {}
    final_payloads: dict[str, list[tuple[str, bytes]]] = {}
    preview_live_files: dict[tuple[str, str], bytes] = {}

    try:
        for srv_name in ordered_names:
            srv_cfg = config.servers[srv_name]
            tr = factory(srv_cfg)
            transports[srv_name] = tr
            srv_res = ServerDeployResult(server=srv_name, role=srv_cfg.role)
            report.servers[srv_name] = srv_res
            if not dry_run:
                lock = tr.run(f"mkdir -p /var/backups/victor && mkdir {_DEPLOY_LOCK}", sudo=True)
                if lock.returncode != 0:
                    detail = (lock.stderr or lock.stdout).strip() or f"exit {lock.returncode}"
                    raise DeployError(
                        f"[{srv_name}] Could not acquire deploy lock {_DEPLOY_LOCK}: {detail}"
                    )
                locked_servers.append(srv_name)

        for srv_name in ordered_names:
            final_payloads[srv_name] = _preview_server_targets(
                srv_name=srv_name,
                srv_cfg=config.servers[srv_name],
                transport=transports[srv_name],
                target_files=targets[srv_name],
                ddns_zones=ddns_zones,
                freeze_ddns=freeze_ddns,
                managed_hostnames=managed_hostnames,
                deployed_serials=deployed_serials,
                preview_live_files=preview_live_files,
                srv_res=report.servers[srv_name],
                report=report,
                zone_files=zone_files,
            )

        if dry_run:
            report.succeeded = True
            return report

        if not auto_approve:
            approved = confirm_callback(report.diffs) if confirm_callback is not None else False
            if not approved:
                report.aborted = True
                report.succeeded = False
                return report

        active_servers = [
            srv_name
            for srv_name in ordered_names
            if force_reload or report.servers[srv_name].files_changed > 0
        ]
        for srv_name in ordered_names:
            if srv_name not in active_servers:
                report.servers[srv_name].skipped_unchanged = True

        if not active_servers:
            report.succeeded = True
            return report

        deploy_id = _allocate_remote_deploy_id(transports, active_servers, base_deploy_id)
        report.deploy_id = deploy_id

        for srv_name in active_servers:
            srv_cfg = config.servers[srv_name]
            tr = transports[srv_name]
            srv_res = report.servers[srv_name]
            frozen_by_server[srv_name] = []
            refreshed, still_ok = _freeze_and_refresh_primary(
                srv_name=srv_name,
                srv_cfg=srv_cfg,
                transport=tr,
                ddns_zones=ddns_zones,
                freeze_ddns=freeze_ddns,
                auto_approve=auto_approve,
                confirm_callback=confirm_callback,
                raw_targets=targets[srv_name],
                current_payloads=final_payloads[srv_name],
                preview_live_files=preview_live_files,
                managed_hostnames=managed_hostnames,
                deployed_serials=deployed_serials,
                srv_res=srv_res,
                frozen_zones=frozen_by_server[srv_name],
                zone_files=zone_files,
            )
            thawed_by_server[srv_name] = []
            final_payloads[srv_name] = refreshed
            if not still_ok:
                report.aborted = True
                report.succeeded = False
                return report

            stage_dir = _create_remote_stage_dir(tr, deploy_id)
            stage_dirs[srv_name] = stage_dir
            backup_dir, backed_up, created = _backup_stage_and_validate_server(
                srv_name=srv_name,
                srv_cfg=srv_cfg,
                transport=tr,
                deploy_id=deploy_id,
                stage_dir=stage_dir,
                payloads=final_payloads[srv_name],
                srv_res=srv_res,
                zone_files=zone_files,
            )
            backups_by_server[srv_name] = (backup_dir, backed_up, created)

        expected_serials = (
            deployed_serials
            if any(config.servers[name].role == "primary" for name in ordered_names)
            else {}
        )
        smoke_zones: list[str] = list(config.network.all_forward_zones())
        for z in (*ddns_zones, *deployed_serials):
            if z not in smoke_zones:
                smoke_zones.append(z)

        swapped_servers: list[str] = []
        try:
            for srv_name in active_servers:
                swapped_servers.append(srv_name)
                _swap_thaw_and_reload_server(
                    srv_name=srv_name,
                    srv_cfg=config.servers[srv_name],
                    transport=transports[srv_name],
                    stage_dir=stage_dirs[srv_name],
                    payloads=final_payloads[srv_name],
                    frozen=frozen_by_server.get(srv_name, []),
                    thawed=thawed_by_server[srv_name],
                    srv_res=report.servers[srv_name],
                )

            for srv_name in active_servers:
                checks = _run_smoke_checks(
                    transport=transports[srv_name],
                    server_name=srv_name,
                    server_cfg=config.servers[srv_name],
                    config=config,
                    smoke_zones=smoke_zones,
                    smoke_domain=smoke_domain,
                    expected_serials=expected_serials,
                )
                report.servers[srv_name].smoke_checks = checks
                failed = [c for c in checks if not c.passed]
                if failed:
                    details = "; ".join(f"{c.check}: {c.detail}" for c in failed)
                    raise RuntimeError(f"[{srv_name}] Post-deploy smoke test failed: {details}")

            report.succeeded = True
        except (Exception, KeyboardInterrupt) as exc:
            report.error = (
                "Deployment interrupted by user (KeyboardInterrupt)"
                if isinstance(exc, KeyboardInterrupt) and not str(exc)
                else str(exc)
            )
            report.succeeded = False
            for srv_name in reversed(swapped_servers):
                backup_dir, backed_up, created = backups_by_server[srv_name]
                _rollback_server(
                    transport=transports[srv_name],
                    server_cfg=config.servers[srv_name],
                    backup_dir=backup_dir,
                    stage_dir=stage_dirs[srv_name],
                    backed_up_paths=backed_up,
                    created_paths=created,
                    frozen_zones=frozen_by_server.get(srv_name, []),
                    thawed_zones=thawed_by_server.get(srv_name, []),
                    deployed_serials=deployed_serials,
                    result=report.servers[srv_name],
                    zone_files=zone_files,
                )
            report.rolled_back = bool(swapped_servers) and all(
                report.servers[s].rolled_back for s in swapped_servers
            )

        if report.succeeded:
            for srv_name in active_servers:
                try:
                    _prune_old_backups(
                        transports[srv_name],
                        keep=backup_retention,
                        warnings=report.servers[srv_name].warnings,
                    )
                except KeyboardInterrupt:
                    report.servers[srv_name].warnings.append(
                        "Backup pruning interrupted by user (deploy already succeeded)."
                    )
                    break
    finally:
        for srv_name, frozen in frozen_by_server.items():
            cleanup_tr = transports.get(srv_name)
            if cleanup_tr is None:
                continue
            for zone in reversed(frozen):
                cleanup_thaw_res = _safe_remote_run(
                    cleanup_tr,
                    f"rndc thaw {shlex.quote(zone)}",
                    sudo=True,
                    warnings=report.servers[srv_name].warnings,
                    context=f"CRITICAL: Cleanup rndc thaw '{zone}'",
                )
                if cleanup_thaw_res is not None and cleanup_thaw_res.returncode != 0:
                    report.servers[srv_name].warnings.append(
                        f"CRITICAL: Failed to thaw zone '{zone}' in cleanup."
                    )
            cleanup_stage = stage_dirs.get(srv_name)
            if cleanup_stage:
                _safe_remote_run(
                    cleanup_tr,
                    f"rm -rf {shlex.quote(cleanup_stage)}",
                    sudo=True,
                    warnings=report.servers[srv_name].warnings,
                    context=f"Cleanup staging {cleanup_stage}",
                )

        for srv_name in reversed(locked_servers):
            result = report.servers[srv_name]
            released = _safe_remote_run(
                transports[srv_name],
                f"rmdir {_DEPLOY_LOCK} && :",
                sudo=True,
                warnings=result.warnings,
                context="Release deploy lock",
            )
            if released is not None and released.returncode != 0:
                detail = (
                    released.stderr or released.stdout
                ).strip() or f"exit {released.returncode}"
                result.warnings.append(f"Could not release deploy lock {_DEPLOY_LOCK}: {detail}")

        for cleanup_tr in transports.values():
            with contextlib.suppress(OSError, paramiko.SSHException):
                cleanup_tr.close()

    return report
