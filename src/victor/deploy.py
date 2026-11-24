"""Transactional SSH deployment, DDNS freeze/thaw, smoke tests, and auto-rollback."""

from __future__ import annotations

import difflib
import posixpath
import re
import shlex
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from victor.build import BuildManifest, extract_preserved_ddns_records
from victor.config import ServerConfig, VictorConfig
from victor.inventory import inventory_dir_path, inventory_exists, load_inventory
from victor.parsers.bind import parse_zone_file
from victor.transport import ParamikoTransport, RemoteTransport

TransportFactory = Callable[[ServerConfig], RemoteTransport]
ConfirmCallback = Callable[[list["FileDiff"]], bool]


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


def _load_generated_targets(
    config: VictorConfig,
    *,
    generated_dir: Path,
    server_filter: str | None,
) -> dict[str, list[tuple[str, bytes]]]:
    """Load generated `(remote_path, bytes)` pairs grouped by server."""
    if not generated_dir.is_dir():
        raise DeployError(
            f"Generated directory not found at {generated_dir}. Run 'victor build' first."
        )

    targets: dict[str, list[tuple[str, bytes]]] = {}
    manifest_path = generated_dir / "build-manifest.json"
    if manifest_path.is_file():
        manifest = BuildManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest.files:
            if server_filter is not None and entry.server != server_filter:
                continue
            if entry.server not in config.servers:
                continue
            local_file = generated_dir / entry.local_rel_path
            if not local_file.is_file():
                raise DeployError(f"Generated file listed in manifest missing: {local_file}")
            targets.setdefault(entry.server, []).append(
                (entry.remote_path, local_file.read_bytes())
            )
    else:
        for srv_name in config.servers:
            if server_filter is not None and srv_name != server_filter:
                continue
            srv_dir = generated_dir / srv_name
            if not srv_dir.is_dir():
                continue
            for file_path in sorted(srv_dir.rglob("*")):
                if file_path.is_file():
                    rel = file_path.relative_to(srv_dir).as_posix()
                    targets.setdefault(srv_name, []).append((f"/{rel}", file_path.read_bytes()))

    if not targets:
        raise DeployError(
            f"No generated configs found under {generated_dir}. Run 'victor build' first."
        )
    return targets


def _ordered_server_names(config: VictorConfig, selected: set[str]) -> list[str]:
    """Deploy secondary servers before primary per ADR 0003."""
    secondaries = [
        name for name, cfg in config.servers.items() if name in selected and cfg.role == "secondary"
    ]
    primaries = [
        name for name, cfg in config.servers.items() if name in selected and cfg.role == "primary"
    ]
    return secondaries + primaries


def _splice_live_ddns_and_serial(
    *,
    generated_text: str,
    live_frozen_text: str,
    zone_name: str,
    managed_hostnames: set[str],
) -> tuple[str, int]:
    """Ensure generated zone preserves live frozen DHCID records and bumps SOA serial."""
    gen_parsed = parse_zone_file(generated_text, origin=zone_name)
    live_parsed = parse_zone_file(live_frozen_text, origin=zone_name)
    gen_serial = gen_parsed.soa.serial if gen_parsed.soa else 1
    live_serial = live_parsed.soa.serial if live_parsed.soa else 0

    updated = generated_text
    if live_serial >= gen_serial:
        new_serial = live_serial + 1
        updated = re.sub(
            rf"\b{gen_serial}\b(?=\s*;\s*serial)",
            str(new_serial),
            updated,
            count=1,
        )
    else:
        new_serial = gen_serial

    existing_dhcid = {r.fqdn for r in gen_parsed.records if r.rtype == "DHCID"}
    live_records = extract_preserved_ddns_records(
        live_frozen_text,
        origin=zone_name,
        managed_hostnames=managed_hostnames,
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

    return updated, len(extra_lines)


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


def _run_remote_validation(
    *,
    transport: RemoteTransport,
    server_cfg: ServerConfig,
    stage_dir: str,
    zone_files: list[tuple[str, str]],
) -> None:
    """Validate staged configs on the target server before swapping live files."""
    # Preserve existing TSIG key files inside stage chroot so named-checkconf can resolve includes.
    inc_dir = server_cfg.paths.named_include_dir
    stage_inc = posixpath.join(stage_dir, inc_dir.lstrip("/"))
    transport.run(
        f"mkdir -p {shlex.quote(stage_inc)} && cp -f {shlex.quote(inc_dir)}/*.key "
        f"{shlex.quote(stage_inc)}/ 2>/dev/null || true",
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
    smoke_domain: str,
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

    for domain in (
        config.network.main_domain.rstrip("."),
        config.network.lab_domain.rstrip("."),
    ):
        soa_res = transport.run(f"dig @127.0.0.1 {shlex.quote(domain)} SOA +short +time=2 +tries=1")
        soa_ok = soa_res.returncode == 0 and bool(soa_res.stdout.strip())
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


def _rollback_server(
    *,
    transport: RemoteTransport,
    server_cfg: ServerConfig,
    backup_dir: str,
    backed_up_paths: list[str],
    created_paths: list[str],
    frozen_zones: list[str],
    result: ServerDeployResult,
) -> None:
    """Restore backed-up configs, delete newly created files, thaw, and reload services."""
    for remote_path in backed_up_paths:
        backup_file = posixpath.join(backup_dir, remote_path.lstrip("/"))
        cp_res = transport.run(
            f"cp -p {shlex.quote(backup_file)} {shlex.quote(remote_path)}",
            sudo=True,
        )
        if cp_res.returncode != 0:
            result.warnings.append(
                f"Rollback copy failed for {remote_path}: {cp_res.stderr.strip()}"
            )

    for created in created_paths:
        transport.run(f"rm -f {shlex.quote(created)}", sudo=True)

    for zone in list(reversed(frozen_zones)):
        transport.run(f"rndc thaw {shlex.quote(zone)}", sudo=True)
    frozen_zones.clear()

    transport.run(
        f"systemctl reload-or-restart {shlex.quote(server_cfg.paths.named_service)}",
        sudo=True,
    )
    transport.run(
        f"systemctl restart {shlex.quote(server_cfg.paths.dhcpd_service)}",
        sudo=True,
    )
    result.rolled_back = True


def deploy_workspace(
    config: VictorConfig,
    *,
    base_dir: Path,
    generated_dir: Path | None = None,
    server_filter: str | None = None,
    dry_run: bool = False,
    auto_approve: bool = False,
    freeze_ddns: bool = True,
    smoke_domain: str = ".",
    confirm_callback: ConfirmCallback | None = None,
    transport_factory: TransportFactory | None = None,
    now: datetime | None = None,
) -> DeployReport:
    """Deploy generated BIND9 & ISC DHCP configs atomically with auto-rollback."""
    gen_root = generated_dir or (base_dir / config.workspace.generated_dir)
    targets = _load_generated_targets(config, generated_dir=gen_root, server_filter=server_filter)
    deploy_id = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    report = DeployReport(deploy_id=deploy_id, dry_run=dry_run)

    managed_hostnames: set[str] = set()
    inv_dir = inventory_dir_path(config, base_dir)
    if inventory_exists(inv_dir):
        inv = load_inventory(inv_dir)
        for h in inv.hosts:
            if h.status != "retired" and h.mode in ("static", "reserved"):
                managed_hostnames.add(h.hostname.lower())
                managed_hostnames.update(a.lower() for a in h.aliases)

    factory: TransportFactory = transport_factory or ParamikoTransport
    ordered_names = _ordered_server_names(config, set(targets))
    transports: dict[str, RemoteTransport] = {}
    frozen_by_server: dict[str, list[str]] = {}
    backups_by_server: dict[str, tuple[str, list[str], list[str]]] = {}
    stage_dirs: dict[str, str] = {}
    final_payloads: dict[str, list[tuple[str, bytes]]] = {}

    try:
        # Phase 1: Connect, freeze DDNS zones on primary, splice live DDNS records, compute diffs.
        for srv_name in ordered_names:
            srv_cfg = config.servers[srv_name]
            tr = factory(srv_cfg)
            transports[srv_name] = tr
            srv_res = ServerDeployResult(server=srv_name, role=srv_cfg.role)
            report.servers[srv_name] = srv_res

            frozen_zones: list[str] = []
            if freeze_ddns and srv_cfg.role == "primary":
                for zone in config.network.ddns_zones:
                    fr_res = tr.run(f"rndc freeze {shlex.quote(zone)}", sudo=True)
                    if fr_res.returncode == 0:
                        frozen_zones.append(zone)
                    else:
                        detail = (
                            fr_res.stderr or fr_res.stdout
                        ).strip() or f"exit {fr_res.returncode}"
                        srv_res.warnings.append(f"rndc freeze '{zone}' skipped/warn: {detail}")
                srv_res.frozen_zones = list(frozen_zones)
            frozen_by_server[srv_name] = frozen_zones

            srv_files: list[tuple[str, bytes]] = []
            for remote_path, content_bytes in targets[srv_name]:
                existing: bytes | None = None
                if tr.file_exists(remote_path):
                    existing = tr.read_bytes(remote_path)

                # Preserve newly added live DHCID entries on frozen primary DDNS zone files.
                if (
                    srv_cfg.role == "primary"
                    and existing is not None
                    and remote_path.endswith(".zone")
                ):
                    zone_origin = posixpath.basename(remote_path)[: -len(".zone")]
                    if zone_origin in frozen_zones:
                        spliced, added_cnt = _splice_live_ddns_and_serial(
                            generated_text=content_bytes.decode("utf-8"),
                            live_frozen_text=existing.decode("utf-8", errors="replace"),
                            zone_name=zone_origin,
                            managed_hostnames=managed_hostnames,
                        )
                        content_bytes = spliced.encode("utf-8")
                        if added_cnt > 0:
                            srv_res.warnings.append(
                                f"Preserved {added_cnt} live DDNS record(s) in '{zone_origin}'."
                            )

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

            final_payloads[srv_name] = srv_files

        if dry_run:
            report.succeeded = True
            return report

        if not auto_approve:
            approved = confirm_callback(report.diffs) if confirm_callback is not None else False
            if not approved:
                report.aborted = True
                report.succeeded = False
                return report

        # Phase 2: Timestamped backup, SFTP staging, and remote validation BEFORE live swap.
        for srv_name in ordered_names:
            srv_cfg = config.servers[srv_name]
            tr = transports[srv_name]
            srv_res = report.servers[srv_name]

            backup_dir = f"/var/backups/victor/{deploy_id}"
            stage_dir = f"/tmp/victor-stage-{deploy_id}"
            stage_dirs[srv_name] = stage_dir
            srv_res.backup_dir = backup_dir

            backed_up: list[str] = []
            created: list[str] = []
            zone_files: list[tuple[str, str]] = []

            # Back up target files + /etc/sysconfig/dhcpd for safety
            backup_candidates = [rp for rp, _ in final_payloads[srv_name]]
            if srv_cfg.paths.dhcpd_sysconfig not in backup_candidates:
                backup_candidates.append(srv_cfg.paths.dhcpd_sysconfig)

            for remote_path in backup_candidates:
                if tr.file_exists(remote_path):
                    dest = posixpath.join(backup_dir, remote_path.lstrip("/"))
                    dest_dir = posixpath.dirname(dest)
                    cp_res = tr.run(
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

            backups_by_server[srv_name] = (backup_dir, backed_up, created)

            for remote_path, data in final_payloads[srv_name]:
                staged_path = posixpath.join(stage_dir, remote_path.lstrip("/"))
                tr.write_bytes(staged_path, data)
                if remote_path.endswith(".zone"):
                    zone_files.append(
                        (posixpath.basename(remote_path)[: -len(".zone")], remote_path)
                    )

            _run_remote_validation(
                transport=tr,
                server_cfg=srv_cfg,
                stage_dir=stage_dir,
                zone_files=zone_files,
            )
            srv_res.validated = True

        # Phase 3: Swap live files, thaw DDNS zones, reload/restart services, smoke test.
        swapped_servers: list[str] = []
        try:
            for srv_name in ordered_names:
                srv_cfg = config.servers[srv_name]
                tr = transports[srv_name]
                srv_res = report.servers[srv_name]
                stage_dir = stage_dirs[srv_name]

                for remote_path, _ in final_payloads[srv_name]:
                    staged_path = posixpath.join(stage_dir, remote_path.lstrip("/"))
                    parent = posixpath.dirname(remote_path)
                    swap_res = tr.run(
                        f"mkdir -p {shlex.quote(parent)} && "
                        f"cp {shlex.quote(staged_path)} {shlex.quote(remote_path)}",
                        sudo=True,
                    )
                    if swap_res.returncode != 0:
                        raise RuntimeError(
                            f"[{srv_name}] Failed to swap {remote_path}: {swap_res.stderr.strip()}"
                        )
                srv_res.swapped = True
                swapped_servers.append(srv_name)

                # Thaw primary DDNS zones before/with named reload.
                frozen = frozen_by_server.get(srv_name, [])
                for zone in list(reversed(frozen)):
                    thaw_res = tr.run(f"rndc thaw {shlex.quote(zone)}", sudo=True)
                    if thaw_res.returncode != 0:
                        raise RuntimeError(
                            f"[{srv_name}] Failed to thaw zone '{zone}': {thaw_res.stderr.strip()}"
                        )
                    frozen.remove(zone)

                named_reload = tr.run(
                    f"systemctl reload-or-restart {shlex.quote(srv_cfg.paths.named_service)}",
                    sudo=True,
                )
                if named_reload.returncode != 0:
                    raise RuntimeError(
                        f"[{srv_name}] Failed to reload {srv_cfg.paths.named_service}: "
                        f"{(named_reload.stderr or named_reload.stdout).strip()}"
                    )

                dhcpd_restart = tr.run(
                    f"systemctl restart {shlex.quote(srv_cfg.paths.dhcpd_service)}",
                    sudo=True,
                )
                if dhcpd_restart.returncode != 0:
                    raise RuntimeError(
                        f"[{srv_name}] Failed to restart {srv_cfg.paths.dhcpd_service}: "
                        f"{(dhcpd_restart.stderr or dhcpd_restart.stdout).strip()}"
                    )
                srv_res.reloaded = True

            # Smoke tests across all deployed servers.
            for srv_name in ordered_names:
                srv_cfg = config.servers[srv_name]
                tr = transports[srv_name]
                srv_res = report.servers[srv_name]
                checks = _run_smoke_checks(
                    transport=tr,
                    server_name=srv_name,
                    server_cfg=srv_cfg,
                    config=config,
                    smoke_domain=smoke_domain,
                )
                srv_res.smoke_checks = checks
                failed = [c for c in checks if not c.passed]
                if failed:
                    details = "; ".join(f"{c.check}: {c.detail}" for c in failed)
                    raise RuntimeError(f"[{srv_name}] Post-deploy smoke test failed: {details}")

            report.succeeded = True
        except Exception as exc:
            report.error = str(exc)
            report.succeeded = False
            for srv_name in reversed(swapped_servers):
                backup_dir, backed_up, created = backups_by_server[srv_name]
                _rollback_server(
                    transport=transports[srv_name],
                    server_cfg=config.servers[srv_name],
                    backup_dir=backup_dir,
                    backed_up_paths=backed_up,
                    created_paths=created,
                    frozen_zones=frozen_by_server.get(srv_name, []),
                    result=report.servers[srv_name],
                )
            report.rolled_back = any(r.rolled_back for r in report.servers.values())
    finally:
        # Ensure any still-frozen zones are thawed and staging directories are removed.
        for srv_name, frozen in frozen_by_server.items():
            cleanup_tr = transports.get(srv_name)
            if cleanup_tr is None:
                continue
            for zone in reversed(frozen):
                thaw_res = cleanup_tr.run(f"rndc thaw {shlex.quote(zone)}", sudo=True)
                if thaw_res.returncode != 0:
                    report.servers[srv_name].warnings.append(
                        f"CRITICAL: Failed to thaw zone '{zone}' in cleanup."
                    )
            cleanup_stage = stage_dirs.get(srv_name)
            if cleanup_stage:
                cleanup_tr.run(f"rm -rf {shlex.quote(cleanup_stage)}", sudo=False)

        for cleanup_tr in transports.values():
            cleanup_tr.close()

    return report
