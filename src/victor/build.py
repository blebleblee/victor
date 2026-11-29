"""Deterministic BIND9 and ISC DHCP config generator and validator (`victor build`)."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import platform
import posixpath
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from jinja2 import Environment, PackageLoader
from pydantic import BaseModel, Field

from victor.audit import resolve_snapshot_id
from victor.config import (
    SAFE_SERVER_NAME_RE,
    ServerConfig,
    VictorConfig,
)
from victor.config import (
    reverse_subnets_for_cidr as reverse_subnets_for_cidr,
)
from victor.inventory import (
    HostEntry,
    Inventory,
    ZoneExtraRecord,
    ZoneSettings,
    inventory_dir_path,
    load_inventory,
    validate_inventory_policies,
)
from victor.parsers.bind import (
    BindZoneRecord,
    FileLoader,
    make_snapshot_file_loader,
    parse_named_conf,
    parse_zone_file,
    resolve_bind_zone_path,
)
from victor.parsers.dhcpd import parse_dhcpd_conf

_ARM64 = platform.machine().lower() in {"arm64", "aarch64"}

DEFAULT_BIND9_IMAGE = os.environ.get(
    "VICTOR_BIND9_IMAGE",
    "docker.io/ubuntu/bind9@sha256:235359759caf79a19890352961db1798dc81c46da2f528ec801c6a92fc09d1a4"
    if _ARM64
    else (
        "docker.io/internetsystemsconsortium/bind9@"
        "sha256:1ffb29c718ee2540c5643c1e8166629a07bbd505f99107baae535e9f86eb7eef"
    ),
)
DEFAULT_DHCPD_IMAGE = os.environ.get(
    "VICTOR_DHCPD_IMAGE",
    "docker.io/networkboot/dhcpd@sha256:6cc763e52a0a3a202d5e3980bb53749d7d4a19e1473a1b8c8f0a3072e1c1981d"
    if _ARM64
    else (
        "docker.io/networkboot/dhcpd@"
        "sha256:e99bbfbd6fb2f7e19fa4ce18aeebea02ab6377d6e909adc2b303a694edfb7219"
    ),
)


class LocalCommandRunner(Protocol):
    """Callable executing a local validation command, optionally with stdin bytes."""

    def __call__(
        self, cmd: list[str], *, stdin_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[str]: ...


class BuildError(ValueError):
    """Raised when config generation or required validation fails."""


class GeneratedFileInfo(BaseModel):
    """Metadata for a generated configuration or zone file."""

    server: str
    remote_path: str
    local_rel_path: str
    sha256: str


class ValidationCheckResult(BaseModel):
    """Result of a single post-build validation check."""

    name: str
    server: str
    backend: Literal["self", "local", "podman", "docker"]
    status: Literal["pass", "fail", "skipped"]
    detail: str


class BuildManifest(BaseModel):
    """Manifest written alongside generated configs (`generated/build-manifest.json`)."""

    built_at: str
    validation_passed: bool = True
    config_sha256: str | None = None
    inventory_sha256: str | None = None
    managed_hostnames: list[str] = Field(default_factory=list)
    snapshot_used: str | None = None
    ddns_zones: list[str] = Field(default_factory=list)
    serials: dict[str, int] = Field(default_factory=dict)
    preserved_ddns_counts: dict[str, int] = Field(default_factory=dict)
    files: list[GeneratedFileInfo] = Field(default_factory=list)
    validations: list[ValidationCheckResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def missing_native_checks(self) -> list[tuple[str, str]]:
        required = {
            (file.server, check) for file in self.files for check in ("named-checkconf", "dhcpd -t")
        }
        required.update(
            (file.server, f"named-checkzone.{posixpath.basename(file.remote_path)[:-5]}")
            for file in self.files
            if file.remote_path.endswith(".zone")
        )
        passed = {
            (check.server, check.name)
            for check in self.validations
            if check.backend != "self" and check.status == "pass"
        }
        return sorted(required - passed)


def compute_build_input_hashes(config: VictorConfig, inventory: Inventory) -> tuple[str, str]:
    """Compute deterministic SHA-256 hashes of build-significant config and inventory inputs."""
    cfg_json = json.dumps(config.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    inv_payload = {
        "network": inventory.network.model_dump(mode="json"),
        "rooms": {k: r.model_dump(mode="json") for k, r in sorted(inventory.rooms.items())},
        "hosts": sorted(
            [
                [
                    h.hostname,
                    h.zone,
                    str(h.ip) if h.ip is not None else None,
                    h.mac,
                    h.mode,
                    h.status == "retired",
                    list(h.aliases),
                ]
                for h in inventory.hosts
                if h.mode in ("static", "reserved")
            ],
            key=lambda item: (str(item[0]), str(item[1]), str(item[2])),
        ),
    }
    inv_json = json.dumps(inv_payload, sort_keys=True, separators=(",", ":"))
    return (
        hashlib.sha256(cfg_json.encode("utf-8")).hexdigest(),
        hashlib.sha256(inv_json.encode("utf-8")).hexdigest(),
    )


@dataclass(frozen=True)
class _ZoneDecl:
    name: str
    filename: str
    ddns_enabled: bool
    dnssec_policy: str | None = None
    key_directory: str | None = None
    inline_signing: bool = False


@dataclass(frozen=True)
class _DhcpHostView:
    dhcp_name: str
    hostname: str
    mac: str
    ip: str
    zone: str
    zone_domain: str


def _jinja_env() -> Environment:
    return Environment(
        loader=PackageLoader("victor", "templates"),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def _resolve_server_ip(
    server_name: str,
    server_cfg: ServerConfig,
    inventory: Inventory,
    role_index: int,
) -> ipaddress.IPv4Address:
    if server_cfg.ip is not None:
        return server_cfg.ip
    try:
        return ipaddress.IPv4Address(server_cfg.host)
    except ipaddress.AddressValueError:
        pass
    for host in inventory.hosts:
        if host.status != "retired" and host.hostname == server_name and host.ip is not None:
            return host.ip
    if role_index < len(inventory.network.dns_servers):
        return inventory.network.dns_servers[role_index]
    raise BuildError(
        f"Cannot determine LAN IPv4 for server '{server_name}' (host='{server_cfg.host}'). "
        f"Set `servers.{server_name}.ip` in victor.yaml."
    )


def next_soa_serial(
    *,
    existing_serials: list[int],
    explicit_serial: int | None = None,
    now: datetime | None = None,
) -> int:
    """Compute a monotonically increasing YYYYMMDDNN SOA serial."""
    if explicit_serial is not None:
        return explicit_serial
    today_base = int((now or datetime.now(UTC)).strftime("%Y%m%d01"))
    highest = max((s for s in existing_serials if s >= 0), default=0)
    return max(today_base, highest + 1)


def extract_preserved_ddns_records(
    zone_text: str,
    *,
    origin: str,
    managed_hostnames: set[str],
    source_path: str | None = None,
    directory: str | None = None,
    file_loader: FileLoader | None = None,
) -> list[BindZoneRecord]:
    """Extract active DDNS (`DHCID`-backed) records not overridden by managed inventory."""
    parsed = parse_zone_file(
        zone_text,
        origin=origin,
        source_path=source_path,
        directory=directory,
        file_loader=file_loader,
    )
    dhcid_fqdns = {rec.fqdn for rec in parsed.records if rec.rtype == "DHCID"}
    if not dhcid_fqdns:
        return []

    clean_origin = origin.strip().rstrip(".")
    preserved: list[BindZoneRecord] = []
    for rec in parsed.records:
        if rec.fqdn not in dhcid_fqdns:
            continue
        if rec.rtype not in ("A", "AAAA", "PTR", "TXT", "DHCID"):
            continue
        short_owner = rec.fqdn.rstrip(".").split(".")[0].lower()
        if short_owner in managed_hostnames:
            continue
        norm_owner = "@" if rec.fqdn == clean_origin else f"{rec.fqdn.rstrip('.')}."
        preserved.append(rec.model_copy(update={"owner": norm_owner}))
    return preserved


@dataclass(frozen=True)
class _SnapshotZoneBundle:
    snapshot_id: str | None
    texts: dict[str, str]
    paths: dict[str, str]
    directory: str | None = None
    loader: FileLoader | None = None


def _load_snapshot_zone_bundle(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str | None,
) -> _SnapshotZoneBundle:
    """Load primary zone texts and snapshot file loader from LATEST or explicit snapshot."""
    snapshots_base = base_dir / config.workspace.snapshots_dir
    if snapshot_id is None and not (snapshots_base / "LATEST").is_file():
        return _SnapshotZoneBundle(snapshot_id=None, texts={}, paths={})
    resolved = resolve_snapshot_id(base_dir, config, snapshot_id)
    primaries = [name for name, cfg in config.servers.items() if cfg.role == "primary"]
    if not primaries:
        return _SnapshotZoneBundle(snapshot_id=resolved, texts={}, paths={})
    pri_name = primaries[0]
    pri_cfg = config.servers[pri_name]
    files_root = snapshots_base / resolved / pri_name / "files"
    if not files_root.is_dir():
        return _SnapshotZoneBundle(snapshot_id=resolved, texts={}, paths={})

    loader = make_snapshot_file_loader(files_root)
    named_txt = loader(pri_cfg.paths.named_conf)
    if named_txt is None:
        return _SnapshotZoneBundle(snapshot_id=resolved, texts={}, paths={}, loader=loader)
    named_cfg = parse_named_conf(
        named_txt,
        source_path=pri_cfg.paths.named_conf,
        file_loader=loader,
    )
    texts: dict[str, str] = {}
    paths: dict[str, str] = {}
    for z_name, z_cfg in named_cfg.zones.items():
        if z_cfg.zone_type == "master" and z_cfg.file:
            z_path = resolve_bind_zone_path(z_cfg.file, named_cfg.directory)
            z_body = loader(z_path)
            if z_body is not None:
                clean = z_name.rstrip(".")
                texts[clean] = z_body
                paths[clean] = z_path
    return _SnapshotZoneBundle(
        snapshot_id=resolved,
        texts=texts,
        paths=paths,
        directory=named_cfg.directory,
        loader=loader,
    )


def _load_snapshot_zone_texts(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str | None,
) -> tuple[str | None, dict[str, str]]:
    """Load primary zone texts from an explicit or LATEST snapshot if available."""
    bundle = _load_snapshot_zone_bundle(config, base_dir=base_dir, snapshot_id=snapshot_id)
    return bundle.snapshot_id, bundle.texts


def _qualify_dns_target(name: str, origin: str) -> str:
    clean = name.strip()
    clean_origin = origin.strip().rstrip(".")
    if clean == "@":
        return f"{clean_origin}." if clean_origin else "."
    if clean.endswith("."):
        return clean
    return f"{clean}.{clean_origin}." if clean_origin else f"{clean}."


def _compute_ns_a_records(
    *,
    origin: str,
    nameservers: list[str],
    hosts: list[HostEntry],
    extra_records: list[ZoneExtraRecord],
    primary_ip: ipaddress.IPv4Address,
    secondary_ips: list[ipaddress.IPv4Address],
) -> list[tuple[str, str]]:
    """Synthesize in-zone glue A records for NS targets lacking an explicit A record."""
    existing_owners = {h.hostname.lower() for h in hosts}
    existing_owners.update(
        r.owner.rstrip(".").lower() for r in extra_records if r.rtype.upper() == "A"
    )
    suffix = f".{origin.lower()}."
    glue: list[tuple[str, str]] = []
    candidate_ips = [primary_ip, *secondary_ips]

    for idx, ns in enumerate(nameservers):
        norm = ns.lower()
        if not norm.endswith("."):
            norm += "."
        if not norm.endswith(suffix):
            continue
        label = norm[: -len(suffix)]
        if "." in label or not label or label in existing_owners:
            continue
        ip_choice = candidate_ips[min(idx, len(candidate_ips) - 1)]
        glue.append((label, str(ip_choice)))
        existing_owners.add(label)

    return glue


def _write_generated_file(
    *,
    output_dir: Path,
    server_name: str,
    remote_path: str,
    content: str,
) -> GeneratedFileInfo:
    rel = Path(server_name) / remote_path.lstrip("/")
    dest = output_dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    dest.write_bytes(data)
    return GeneratedFileInfo(
        server=server_name,
        remote_path=remote_path,
        local_rel_path=rel.as_posix(),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _default_runner(
    cmd: list[str], *, stdin_bytes: bytes | None = None
) -> subprocess.CompletedProcess[str]:
    raw = subprocess.run(cmd, input=stdin_bytes, capture_output=True, check=False)
    return subprocess.CompletedProcess(
        cmd,
        raw.returncode,
        stdout=raw.stdout.decode("utf-8", errors="replace"),
        stderr=raw.stderr.decode("utf-8", errors="replace"),
    )


def _build_files_tar(entries: list[tuple[str, bytes]], *, dirs: list[str] | None = None) -> bytes:
    """Build an in-memory tar archive from directory paths and `(arcname, data)` file pairs."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for rel_dir in dirs or []:
            dir_info = tarfile.TarInfo(name=rel_dir.strip("/"))
            dir_info.type = tarfile.DIRTYPE
            dir_info.mode = 0o755
            tf.addfile(dir_info)
        for arcname, data in entries:
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _build_stage_tar(stage_dir: Path) -> bytes:
    """Package all staged directories and regular files into an in-memory tar archive."""
    all_paths = sorted(stage_dir.rglob("*"))
    dirs = [p.relative_to(stage_dir).as_posix() for p in all_paths if p.is_dir()]
    entries = [
        (p.relative_to(stage_dir).as_posix(), p.read_bytes()) for p in all_paths if p.is_file()
    ]
    return _build_files_tar(entries, dirs=dirs)


def _self_audit_generated(
    *,
    config: VictorConfig,
    inventory: Inventory,
    output_dir: Path,
) -> list[ValidationCheckResult]:
    """Run Victor's built-in BIND9 & ISC DHCP parsers + parity checks on generated files."""
    checks: list[ValidationCheckResult] = []
    dhcp_configs = {}

    for server_name, server_cfg in config.servers.items():
        server_root = output_dir / server_name
        loader = make_snapshot_file_loader(server_root)

        named_txt = loader(server_cfg.paths.named_conf)
        if named_txt is None:
            checks.append(
                ValidationCheckResult(
                    name="self.named_conf",
                    server=server_name,
                    backend="self",
                    status="fail",
                    detail=f"Generated file missing: {server_cfg.paths.named_conf}",
                )
            )
        else:
            named_cfg = parse_named_conf(
                named_txt, source_path=server_cfg.paths.named_conf, file_loader=loader
            )
            ignored_missing_includes = set(inventory.network.extra_key_includes)
            if inventory.network.dhcp.ddns_key_include:
                ignored_missing_includes.add(inventory.network.dhcp.ddns_key_include)
            missing_inc = [
                p for p in named_cfg.missing_includes if p not in ignored_missing_includes
            ]
            if missing_inc:
                checks.append(
                    ValidationCheckResult(
                        name="self.named_conf",
                        server=server_name,
                        backend="self",
                        status="fail",
                        detail=f"Missing generated includes: {missing_inc}",
                    )
                )
            else:
                checks.append(
                    ValidationCheckResult(
                        name="self.named_conf",
                        server=server_name,
                        backend="self",
                        status="pass",
                        detail=f"Parsed {len(named_cfg.zones)} zone declarations cleanly.",
                    )
                )

            if server_cfg.role == "primary":
                for z_name, z_cfg in named_cfg.zones.items():
                    if z_cfg.zone_type == "master" and z_cfg.file:
                        z_path = resolve_bind_zone_path(z_cfg.file, named_cfg.directory)
                        z_txt = loader(z_path)
                        if z_txt is None:
                            checks.append(
                                ValidationCheckResult(
                                    name=f"self.zone.{z_name}",
                                    server=server_name,
                                    backend="self",
                                    status="fail",
                                    detail=f"Missing generated zone file {z_path}",
                                )
                            )
                            continue
                        parsed_z = parse_zone_file(
                            z_txt,
                            origin=z_name,
                            source_path=z_path,
                            directory=named_cfg.directory,
                            file_loader=loader,
                        )
                        ok = parsed_z.soa is not None and any(
                            r.rtype == "NS" for r in parsed_z.records
                        )
                        checks.append(
                            ValidationCheckResult(
                                name=f"self.zone.{z_name}",
                                server=server_name,
                                backend="self",
                                status="pass" if ok else "fail",
                                detail=(
                                    f"Serial {parsed_z.soa.serial if parsed_z.soa else '?'}, "
                                    f"{len(parsed_z.records)} record(s)."
                                ),
                            )
                        )

        dhcp_txt = loader(server_cfg.paths.dhcpd_conf)
        if dhcp_txt is None:
            checks.append(
                ValidationCheckResult(
                    name="self.dhcpd_conf",
                    server=server_name,
                    backend="self",
                    status="fail",
                    detail=f"Generated file missing: {server_cfg.paths.dhcpd_conf}",
                )
            )
        else:
            dhcp_cfg = parse_dhcpd_conf(
                dhcp_txt, source_path=server_cfg.paths.dhcpd_conf, file_loader=loader
            )
            dhcp_configs[server_name] = dhcp_cfg
            checks.append(
                ValidationCheckResult(
                    name="self.dhcpd_conf",
                    server=server_name,
                    backend="self",
                    status="pass",
                    detail=(
                        f"{len(dhcp_cfg.hosts)} reservation(s), "
                        f"{len(dhcp_cfg.failover_peers)} failover peer(s)."
                    ),
                )
            )

    primaries = [n for n, c in config.servers.items() if c.role == "primary"]
    secondaries = [n for n, c in config.servers.items() if c.role == "secondary"]
    if primaries and secondaries:
        p_cfg = dhcp_configs.get(primaries[0])
        for sec in secondaries:
            s_cfg = dhcp_configs.get(sec)
            if p_cfg and s_cfg:
                p_hosts = [(h.name, h.mac, h.fixed_addresses) for h in p_cfg.hosts]
                s_hosts = [(h.name, h.mac, h.fixed_addresses) for h in s_cfg.hosts]
                parity_ok = p_hosts == s_hosts and set(p_cfg.failover_peers) == set(
                    s_cfg.failover_peers
                )
                checks.append(
                    ValidationCheckResult(
                        name="self.dhcp_parity",
                        server="cluster",
                        backend="self",
                        status="pass" if parity_ok else "fail",
                        detail=(
                            f"{len(p_hosts)} reservation(s) matched across {primaries[0]} & {sec}."
                        ),
                    )
                )

    return checks


def _referenced_extra_key_names(inventory: Inventory) -> list[str]:
    """Collect TSIG/rndc key names referenced by modeled BIND blocks."""
    names: list[str] = []
    block_sources = [*inventory.network.acls.values()]
    for blk in (
        inventory.network.logging,
        inventory.network.controls,
        inventory.network.statistics_channels,
    ):
        if blk is not None:
            block_sources.append(blk)

    for blk in block_sources:
        joined = " ".join(blk.statements)
        for group in re.findall(r"\bkeys\s*\{([^}]*)\}", joined, flags=re.IGNORECASE):
            for tok in re.findall(r'"([^"]+)"|([A-Za-z0-9._-]+)', group):
                cand = (tok[0] or tok[1]).strip()
                if cand and cand != inventory.network.dhcp.ddns_key_name and cand not in names:
                    names.append(cand)
        for tok in re.findall(r'\bkey\s+"?([A-Za-z0-9._-]+)"?', joined, flags=re.IGNORECASE):
            if tok and tok != inventory.network.dhcp.ddns_key_name and tok not in names:
                names.append(tok)
    return names


def _write_dummy_tsig_key(dest: Path, key_names: list[str]) -> None:
    if dest.exists() or not key_names:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    blocks = [
        f'key "{name}" {{\n'
        "    algorithm hmac-sha256;\n"
        '    secret "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";\n'
        "};\n"
        for name in key_names
    ]
    dest.write_text("\n".join(blocks), encoding="utf-8")


def _stage_with_dummy_ddns_key(
    *,
    server_root: Path,
    staging_dir: Path,
    inventory: Inventory,
) -> None:
    """Copy generated server files into staging_dir and materialize a dummy TSIG key if needed."""
    shutil.copytree(server_root, staging_dir, dirs_exist_ok=True)
    key_inc = inventory.network.dhcp.ddns_key_include
    key_name = inventory.network.dhcp.ddns_key_name
    if key_inc and key_name:
        _write_dummy_tsig_key(staging_dir / key_inc.lstrip("/"), [key_name])
    extra_key_names = _referenced_extra_key_names(inventory)
    for extra_inc in inventory.network.extra_key_includes:
        fallback_name = "rndc-key" if "rndc" in extra_inc.lower() else "victor-dummy-key"
        _write_dummy_tsig_key(
            staging_dir / extra_inc.lstrip("/"),
            extra_key_names or [fallback_name],
        )


def _rewrite_paths_for_local_check(
    *,
    srv_stage: Path,
    server_cfg: ServerConfig,
    inventory: Inventory,
) -> tuple[Path, Path]:
    """Rewrite absolute paths inside staged configs so local validators run without chroot."""
    named_path = srv_stage / server_cfg.paths.named_conf.lstrip("/")
    if named_path.is_file():
        text = named_path.read_text(encoding="utf-8")
        data_dir = server_cfg.paths.named_data_dir
        zones_inc = posixpath.join(server_cfg.paths.named_include_dir, "victor-zones.conf")
        text = text.replace(f'"{data_dir}"', f'"{srv_stage / data_dir.lstrip("/")}"')
        text = text.replace(f'"{zones_inc}"', f'"{srv_stage / zones_inc.lstrip("/")}"')
        key_inc = inventory.network.dhcp.ddns_key_include
        if key_inc:
            text = text.replace(f'"{key_inc}"', f'"{srv_stage / key_inc.lstrip("/")}"')
        for extra_inc in inventory.network.extra_key_includes:
            text = text.replace(f'"{extra_inc}"', f'"{srv_stage / extra_inc.lstrip("/")}"')
        named_path.write_text(text, encoding="utf-8")

    dhcpd_path = srv_stage / server_cfg.paths.dhcpd_conf.lstrip("/")
    if dhcpd_path.is_file():
        d_text = dhcpd_path.read_text(encoding="utf-8")
        key_inc = inventory.network.dhcp.ddns_key_include
        if key_inc:
            d_text = d_text.replace(f'"{key_inc}"', f'"{srv_stage / key_inc.lstrip("/")}"')
        dhcpd_path.write_text(d_text, encoding="utf-8")

    return named_path, dhcpd_path


def _find_container_runtime(
    runner: LocalCommandRunner = _default_runner,
) -> tuple[str, Literal["podman", "docker"]] | None:
    for name in ("podman", "docker"):
        executable = shutil.which(name)
        if executable and runner([executable, "info"]).returncode == 0:
            return executable, name
    return None


def _run_native_or_docker_validators(
    *,
    config: VictorConfig,
    inventory: Inventory,
    output_dir: Path,
    runner: LocalCommandRunner,
    bind9_image: str,
    dhcpd_image: str,
) -> list[ValidationCheckResult]:
    """Validate generated files with local named-checkconf/dhcpd or Podman/Docker containers."""
    results: list[ValidationCheckResult] = []
    local_named = shutil.which("named-checkconf")
    local_checkzone = shutil.which("named-checkzone")
    local_dhcpd = shutil.which("dhcpd")

    runtime = _find_container_runtime(runner)
    container_backend: Literal["podman", "docker"]
    container_bin, container_backend = runtime if runtime else (None, "docker")

    with tempfile.TemporaryDirectory(prefix="victor-validate-") as tmp_str:
        tmp_root = Path(tmp_str)
        for server_name, server_cfg in config.servers.items():
            srv_generated = output_dir / server_name
            srv_stage = tmp_root / server_name
            _stage_with_dummy_ddns_key(
                server_root=srv_generated,
                staging_dir=srv_stage,
                inventory=inventory,
            )
            # named-checkconf -t validates `directory` (`named_data_dir`) and subdirs even when
            # secondary servers ship no pre-populated zone files in the stage tree.
            data_rel = server_cfg.paths.named_data_dir.lstrip("/")
            (srv_stage / data_rel / "master").mkdir(parents=True, exist_ok=True)
            (srv_stage / data_rel / "slave").mkdir(parents=True, exist_ok=True)

            local_named_conf: Path | None = None
            local_dhcpd_conf: Path | None = None
            is_root = hasattr(os, "geteuid") and os.geteuid() == 0
            if (local_named or local_dhcpd) and not is_root:
                local_named_conf, local_dhcpd_conf = _rewrite_paths_for_local_check(
                    srv_stage=srv_stage,
                    server_cfg=server_cfg,
                    inventory=inventory,
                )

            # 1. named-checkconf & named-checkzone
            stage_tar: bytes | None = None
            if (not local_named or (server_cfg.role == "primary" and not local_checkzone)) and (
                container_bin is not None
            ):
                stage_tar = _build_stage_tar(srv_stage)

            stage_data_root = posixpath.join("/tmp/victor-stage", data_rel)
            if local_named:
                if is_root or local_named_conf is None:
                    cmd = [local_named, "-t", str(srv_stage), server_cfg.paths.named_conf]
                else:
                    cmd = [local_named, str(local_named_conf)]
                proc = runner(cmd)
                results.append(
                    ValidationCheckResult(
                        name="named-checkconf",
                        server=server_name,
                        backend="local",
                        status="pass" if proc.returncode == 0 else "fail",
                        detail=(proc.stderr or proc.stdout).strip() or "OK",
                    )
                )
            elif container_bin is not None:
                cmd = [
                    container_bin,
                    "run",
                    "--rm",
                    "-i",
                    "--entrypoint",
                    "sh",
                    bind9_image,
                    "-c",
                    (
                        f"mkdir -p {shlex.quote(stage_data_root)} && "
                        "tar -xf - -C /tmp/victor-stage && "
                        f"exec named-checkconf -t /tmp/victor-stage "
                        f"{shlex.quote(server_cfg.paths.named_conf)}"
                    ),
                ]
                proc = runner(cmd, stdin_bytes=stage_tar)
                results.append(
                    ValidationCheckResult(
                        name="named-checkconf",
                        server=server_name,
                        backend=container_backend,
                        status="pass" if proc.returncode == 0 else "fail",
                        detail=(proc.stderr or proc.stdout).strip() or "OK",
                    )
                )

            if server_cfg.role == "primary":
                master_dir = srv_stage / server_cfg.paths.named_data_dir.lstrip("/") / "master"
                if master_dir.is_dir():
                    for z_file in sorted(master_dir.glob("*.zone")):
                        zone_origin = z_file.name[: -len(".zone")]
                        if local_checkzone:
                            proc = runner([local_checkzone, zone_origin, str(z_file)])
                            results.append(
                                ValidationCheckResult(
                                    name=f"named-checkzone.{zone_origin}",
                                    server=server_name,
                                    backend="local",
                                    status="pass" if proc.returncode == 0 else "fail",
                                    detail=(proc.stdout or proc.stderr).strip() or "OK",
                                )
                            )
                        elif container_bin is not None:
                            rel_zone = z_file.relative_to(srv_stage).as_posix()
                            proc = runner(
                                [
                                    container_bin,
                                    "run",
                                    "--rm",
                                    "-i",
                                    "--entrypoint",
                                    "sh",
                                    bind9_image,
                                    "-c",
                                    (
                                        "mkdir -p /tmp/victor-stage && "
                                        "tar -xf - -C /tmp/victor-stage && "
                                        f"exec named-checkzone {shlex.quote(zone_origin)} "
                                        f"{shlex.quote('/tmp/victor-stage/' + rel_zone)}"
                                    ),
                                ],
                                stdin_bytes=stage_tar,
                            )
                            results.append(
                                ValidationCheckResult(
                                    name=f"named-checkzone.{zone_origin}",
                                    server=server_name,
                                    backend=container_backend,
                                    status="pass" if proc.returncode == 0 else "fail",
                                    detail=(proc.stdout or proc.stderr).strip() or "OK",
                                )
                            )

            # 2. dhcpd -t
            dhcpd_stage_path = srv_stage / server_cfg.paths.dhcpd_conf.lstrip("/")
            if local_dhcpd:
                target_dhcpd = (
                    local_dhcpd_conf if local_dhcpd_conf is not None else dhcpd_stage_path
                )
                proc = runner([local_dhcpd, "-t", "-cf", str(target_dhcpd)])
                results.append(
                    ValidationCheckResult(
                        name="dhcpd -t",
                        server=server_name,
                        backend="local",
                        status="pass" if proc.returncode == 0 else "fail",
                        detail=(proc.stderr or proc.stdout).strip() or "OK",
                    )
                )
            elif container_bin is not None:
                dhcp_entries: list[tuple[str, bytes]] = []
                if dhcpd_stage_path.is_file():
                    dhcp_entries.append(
                        (server_cfg.paths.dhcpd_conf.lstrip("/"), dhcpd_stage_path.read_bytes())
                    )
                key_inc = inventory.network.dhcp.ddns_key_include
                if key_inc:
                    staged_key = srv_stage / key_inc.lstrip("/")
                    if staged_key.is_file():
                        dhcp_entries.append((key_inc.lstrip("/"), staged_key.read_bytes()))
                dhcp_tar = _build_files_tar(dhcp_entries)
                docker_cmd = [
                    container_bin,
                    "run",
                    "--rm",
                    "-i",
                    "--entrypoint",
                    "sh",
                    dhcpd_image,
                    "-c",
                    (
                        "tar -xf - -C / && "
                        f"exec dhcpd -t -cf {shlex.quote(server_cfg.paths.dhcpd_conf)}"
                    ),
                ]
                proc = runner(docker_cmd, stdin_bytes=dhcp_tar)
                results.append(
                    ValidationCheckResult(
                        name="dhcpd -t",
                        server=server_name,
                        backend=container_backend,
                        status="pass" if proc.returncode == 0 else "fail",
                        detail=(proc.stderr or proc.stdout).strip() or "OK",
                    )
                )

    return results


def _publish_build(stage_dir: Path, target_dir: Path, server_names: set[str]) -> None:
    manifest_name = "build-manifest.json"
    target_dir.mkdir(parents=True, exist_ok=True)
    current_manifest = target_dir / manifest_name
    owned: dict[str, set[Path]] = {}
    if current_manifest.is_symlink():
        raise BuildError(f"Build manifest is a symlink: {current_manifest}")
    if current_manifest.exists():
        try:
            previous = BuildManifest.model_validate_json(
                current_manifest.read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as exc:
            raise BuildError(
                f"Cannot verify existing build manifest {current_manifest}: {exc}"
            ) from exc
        for entry in previous.files:
            path = Path(entry.local_rel_path)
            if (
                not SAFE_SERVER_NAME_RE.fullmatch(entry.server)
                or path.is_absolute()
                or ".." in path.parts
                or len(path.parts) < 2
                or path.parts[0] != entry.server
            ):
                raise BuildError(f"Invalid build output path in {current_manifest}: {path}")
            owned.setdefault(entry.server, set()).update((path, *path.parents))

    for name in sorted(server_names | owned.keys()):
        destination = target_dir / name
        if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
            raise BuildError(f"Build output path is not a regular directory: {destination}")
        if not destination.exists():
            continue
        if name not in owned or any(
            path.is_symlink() or path.relative_to(target_dir) not in owned[name]
            for path in destination.rglob("*")
        ):
            raise BuildError(
                f"Build output directory contains files not owned by Victor: {destination}"
            )

    previous_dir = Path(tempfile.mkdtemp(prefix=".victor-previous-", dir=stage_dir.parent))
    moved: list[str] = []
    installed: list[str] = []
    try:
        for name in sorted(server_names | owned.keys()):
            destination = target_dir / name
            if destination.exists():
                destination.rename(previous_dir / name)
                moved.append(name)
            if name in server_names:
                (stage_dir / name).rename(destination)
                installed.append(name)
        (stage_dir / manifest_name).replace(current_manifest)
    except BaseException:
        for name in reversed(installed):
            (target_dir / name).rename(stage_dir / name)
        for name in reversed(moved):
            (previous_dir / name).rename(target_dir / name)
        shutil.rmtree(previous_dir, ignore_errors=True)
        raise
    else:
        shutil.rmtree(previous_dir, ignore_errors=True)


def build_configs(
    config: VictorConfig,
    *,
    base_dir: Path,
    output_dir: Path | None = None,
    snapshot_id: str | None = None,
    explicit_serial: int | None = None,
    preserve_ddns: bool = True,
    validate: bool = True,
    require_validation: bool = False,
    runner: LocalCommandRunner | None = None,
    bind9_image: str = DEFAULT_BIND9_IMAGE,
    dhcpd_image: str = DEFAULT_DHCPD_IMAGE,
    now: datetime | None = None,
) -> BuildManifest:
    """Render primary/secondary BIND9 & ISC DHCP configs and run validators."""

    if require_validation and not validate:
        raise BuildError("--require-validation cannot be combined with --no-validate.")
    inv_dir = inventory_dir_path(config, base_dir)
    inventory = load_inventory(inv_dir)
    target_dir = output_dir or (base_dir / config.workspace.generated_dir)

    issues = validate_inventory_policies(inventory)
    errors = [i for i in issues if i.severity == "error"]
    if errors:
        msg = "; ".join(i.message for i in errors)
        raise BuildError(f"Inventory policy errors prevent build: {msg}")

    warnings = [i.message for i in issues if i.severity == "warn"]

    server_items = list(config.servers.items())
    server_indices = {name: idx for idx, (name, _) in enumerate(server_items)}
    primaries = [(n, c) for n, c in server_items if c.role == "primary"]
    secondaries = [(n, c) for n, c in server_items if c.role == "secondary"]
    if not primaries:
        raise BuildError("At least one server with role='primary' is required for build.")

    pri_name, pri_cfg = primaries[0]
    primary_ip = _resolve_server_ip(pri_name, pri_cfg, inventory, server_indices[pri_name])
    secondary_ips: list[ipaddress.IPv4Address] = [
        _resolve_server_ip(sec_name, sec_cfg, inventory, server_indices[sec_name])
        for sec_name, sec_cfg in secondaries
    ]

    snap_bundle = (
        _load_snapshot_zone_bundle(config, base_dir=base_dir, snapshot_id=snapshot_id)
        if preserve_ddns
        else _SnapshotZoneBundle(snapshot_id=None, texts={}, paths={})
    )
    resolved_snap_id = snap_bundle.snapshot_id
    snapshot_zones = snap_bundle.texts

    main_domain = inventory.network.main_domain.rstrip(".")
    lab_domain = inventory.network.lab_domain.rstrip(".")
    extra_zones = inventory.network.extra_zones or config.network.extra_zones

    main_zone_settings = inventory.network.zones.get("main")
    lab_zone_settings = inventory.network.zones.get("lab")
    ddns_set = {z.strip().rstrip(".") for z in inventory.network.ddns_zones}
    main_ddns = main_domain in ddns_set
    lab_ddns = lab_domain in ddns_set

    rev_specs: list[tuple[str, ipaddress.IPv4Network]] = []
    rev_ddns_by_origin: dict[str, bool] = {}
    seen_rev_origins: set[str] = set()
    cidr_ddns_pairs: list[tuple[str, bool]] = [
        (inventory.network.subnet_cidr, main_ddns or lab_ddns)
    ]
    for ez in extra_zones:
        ez_is_ddns = ez.ddns_enabled or (ez.domain in ddns_set)
        for cidr in ez.subnets:
            cidr_ddns_pairs.append((cidr, ez_is_ddns))
    for cidr, cidr_ddns in cidr_ddns_pairs:
        for rev_origin, rev_net in reverse_subnets_for_cidr(cidr):
            rev_ddns_by_origin[rev_origin] = rev_ddns_by_origin.get(rev_origin, False) or cidr_ddns
            if rev_origin not in seen_rev_origins:
                seen_rev_origins.add(rev_origin)
                rev_specs.append((rev_origin, rev_net))
    if main_zone_settings is not None and main_zone_settings.ddns_enabled != main_ddns:
        warnings.append(
            f"zones.main.ddns_enabled ({main_zone_settings.ddns_enabled}) differs from "
            f"network.ddns_zones ({inventory.network.ddns_zones}); using network.ddns_zones."
        )
    if lab_zone_settings is not None and lab_zone_settings.ddns_enabled != lab_ddns:
        warnings.append(
            f"zones.lab.ddns_enabled ({lab_zone_settings.ddns_enabled}) differs from "
            f"network.ddns_zones ({inventory.network.ddns_zones}); using network.ddns_zones."
        )

    all_zones: list[_ZoneDecl] = [
        _ZoneDecl(
            name=main_domain,
            filename=f"{main_domain}.zone",
            ddns_enabled=main_ddns,
            dnssec_policy=main_zone_settings.dnssec_policy if main_zone_settings else None,
            key_directory=main_zone_settings.key_directory if main_zone_settings else None,
            inline_signing=main_zone_settings.inline_signing if main_zone_settings else False,
        ),
        _ZoneDecl(
            name=lab_domain,
            filename=f"{lab_domain}.zone",
            ddns_enabled=lab_ddns,
            dnssec_policy=lab_zone_settings.dnssec_policy if lab_zone_settings else None,
            key_directory=lab_zone_settings.key_directory if lab_zone_settings else None,
            inline_signing=lab_zone_settings.inline_signing if lab_zone_settings else False,
        ),
    ]
    for ez in extra_zones:
        if ez.domain in (main_domain, lab_domain):
            continue
        ez_settings = inventory.network.zones.get(ez.domain)
        all_zones.append(
            _ZoneDecl(
                name=ez.domain,
                filename=f"{ez.domain}.zone",
                ddns_enabled=ez.ddns_enabled or (ez.domain in ddns_set),
                dnssec_policy=ez_settings.dnssec_policy if ez_settings else None,
                key_directory=ez_settings.key_directory if ez_settings else None,
                inline_signing=ez_settings.inline_signing if ez_settings else False,
            )
        )
    for rev_origin, _ in rev_specs:
        rev_s = inventory.network.zones.get(rev_origin)
        all_zones.append(
            _ZoneDecl(
                name=rev_origin,
                filename=f"{rev_origin}.zone",
                ddns_enabled=rev_ddns_by_origin.get(rev_origin, False),
                dnssec_policy=rev_s.dnssec_policy if rev_s else None,
                key_directory=rev_s.key_directory if rev_s else None,
                inline_signing=rev_s.inline_signing if rev_s else False,
            )
        )

    # Calculate monotonically increasing serials across inventory & pulled zones.
    existing_serials: list[int] = [z.serial for z in inventory.network.zones.values()]
    for z_name, z_txt in snapshot_zones.items():
        parsed_snap = parse_zone_file(
            z_txt,
            origin=".",
            source_path=snap_bundle.paths.get(z_name),
            directory=snap_bundle.directory,
            file_loader=snap_bundle.loader,
        )
        if parsed_snap.soa is not None:
            existing_serials.append(parsed_snap.soa.serial)
    highest_existing = max((s for s in existing_serials if s >= 0), default=0)
    serial = next_soa_serial(
        existing_serials=existing_serials,
        explicit_serial=explicit_serial,
        now=now,
    )
    if explicit_serial is not None and explicit_serial <= highest_existing:
        warnings.append(
            f"Explicit SOA serial {explicit_serial} is not higher than existing {highest_existing}."
        )

    env = _jinja_env()
    named_tpl = env.get_template("named.conf.j2")
    zones_tpl = env.get_template("named_zones.conf.j2")
    zone_file_tpl = env.get_template("zone_file.j2")
    rev_zone_tpl = env.get_template("reverse_zone_file.j2")
    dhcpd_tpl = env.get_template("dhcpd.conf.j2")

    cfg_hash, inv_hash = compute_build_input_hashes(config, inventory)
    all_managed_hostnames = sorted(
        {
            name.lower()
            for h in inventory.hosts
            if h.status != "retired" and h.mode in ("static", "reserved")
            for name in (h.hostname, *h.aliases)
        }
    )
    manifest = BuildManifest(
        built_at=(now or datetime.now(UTC)).replace(microsecond=0).isoformat(),
        validation_passed=False,
        config_sha256=cfg_hash,
        inventory_sha256=inv_hash,
        managed_hostnames=all_managed_hostnames,
        snapshot_used=resolved_snap_id,
        ddns_zones=[z.name for z in all_zones if z.ddns_enabled],
        warnings=warnings,
    )

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_build_dir = Path(tempfile.mkdtemp(prefix=".victor-build-", dir=target_dir.parent))

    try:
        # Prepare active static/reserved hosts per forward zone.
        active_dns_hosts = [
            h
            for h in inventory.hosts
            if h.status != "retired" and h.mode in ("static", "reserved") and h.ip is not None
        ]
        active_dns_hosts.sort(key=lambda h: (int(h.ip) if h.ip else 0, h.hostname))

        default_ns = [f"ns1.{main_domain}."]
        if secondary_ips:
            default_ns.append(f"ns2.{main_domain}.")

        main_nameservers = (
            [_qualify_dns_target(ns, main_domain) for ns in main_zone_settings.nameservers]
            if main_zone_settings and main_zone_settings.nameservers
            else default_ns
        )
        lab_nameservers = (
            [_qualify_dns_target(ns, lab_domain) for ns in lab_zone_settings.nameservers]
            if lab_zone_settings and lab_zone_settings.nameservers
            else main_nameservers
        )
        primary_ns = (
            _qualify_dns_target(main_zone_settings.primary_ns, main_domain)
            if main_zone_settings and main_zone_settings.primary_ns
            else main_nameservers[0]
        )
        admin_email = (
            _qualify_dns_target(main_zone_settings.admin_email, main_domain)
            if main_zone_settings and main_zone_settings.admin_email
            else f"hostmaster.{main_domain}."
        )

        # Render primary master zone files.
        forward_specs: list[tuple[str, str, ZoneSettings | None, list[str]]] = [
            ("main", main_domain, main_zone_settings, main_nameservers),
            ("lab", lab_domain, lab_zone_settings, lab_nameservers),
        ]
        for ez in extra_zones:
            if ez.domain in (main_domain, lab_domain):
                continue
            ez_settings = inventory.network.zones.get(ez.domain)
            ez_ns = (
                [_qualify_dns_target(ns, ez.domain) for ns in ez_settings.nameservers]
                if ez_settings and ez_settings.nameservers
                else main_nameservers
            )
            forward_specs.append((ez.domain, ez.domain, ez_settings, ez_ns))

        # Compute automatic NS delegation records for child zones under managed parent zones.
        delegations_by_parent: dict[str, list[ZoneExtraRecord]] = {}
        forward_domain_set = {domain for _, domain, _, _ in forward_specs}
        for _, child_domain, _, child_ns in forward_specs:
            if child_domain == main_domain:
                continue
            parent_domain: str | None = None
            parts = child_domain.split(".")
            for idx_part in range(1, len(parts)):
                candidate = ".".join(parts[idx_part:])
                if candidate in forward_domain_set:
                    parent_domain = candidate
                    break
            if parent_domain is not None:
                delegations_by_parent.setdefault(parent_domain, []).extend(
                    ZoneExtraRecord(owner=f"{child_domain}.", rtype="NS", rdata=ns)
                    for ns in child_ns
                )

        for z_key, domain, z_settings, z_ns in forward_specs:
            z_hosts = [h for h in active_dns_hosts if h.zone == z_key]
            extra = list(z_settings.extra_records) if z_settings else []
            existing_ns_pairs = {
                (r.owner.lower(), r.rdata.lower()) for r in extra if r.rtype.upper() == "NS"
            }
            for deleg in delegations_by_parent.get(domain, []):
                pair = (deleg.owner.lower(), deleg.rdata.lower())
                if pair not in existing_ns_pairs:
                    extra.append(deleg)
                    existing_ns_pairs.add(pair)
            managed_names = {h.hostname.lower() for h in z_hosts}
            for h in z_hosts:
                managed_names.update(a.lower() for a in h.aliases)

            preserved: list[BindZoneRecord] = []
            if domain in snapshot_zones:
                preserved = extract_preserved_ddns_records(
                    snapshot_zones[domain],
                    origin=domain,
                    managed_hostnames=managed_names,
                    source_path=snap_bundle.paths.get(domain),
                    directory=snap_bundle.directory,
                    file_loader=snap_bundle.loader,
                )

            ns_glue = _compute_ns_a_records(
                origin=domain,
                nameservers=z_ns,
                hosts=z_hosts,
                extra_records=extra,
                primary_ip=primary_ip,
                secondary_ips=secondary_ips,
            )
            zone_body = zone_file_tpl.render(
                origin=domain,
                ttl=z_settings.ttl if z_settings else "1D",
                primary_ns=(
                    _qualify_dns_target(z_settings.primary_ns, domain)
                    if z_settings and z_settings.primary_ns
                    else primary_ns
                ),
                admin_email=(
                    _qualify_dns_target(z_settings.admin_email, domain)
                    if z_settings and z_settings.admin_email
                    else admin_email
                ),
                serial=serial,
                nameservers=z_ns,
                ns_a_records=ns_glue,
                hosts=z_hosts,
                extra_records=extra,
                preserved_ddns=preserved,
            )
            remote_zone_path = posixpath.join(
                pri_cfg.paths.named_data_dir, "master", f"{domain}.zone"
            )
            manifest.files.append(
                _write_generated_file(
                    output_dir=stage_build_dir,
                    server_name=pri_name,
                    remote_path=remote_zone_path,
                    content=zone_body,
                )
            )
            manifest.serials[domain] = serial
            manifest.preserved_ddns_counts[domain] = len(preserved)

        # Render reverse /24 PTR zone files on primary.
        for rev_origin, rev_net in rev_specs:
            ptr_records: list[tuple[str, str]] = []
            managed_octets: set[str] = set()
            for h in active_dns_hosts:
                if h.ip is not None and h.ip in rev_net:
                    octet = str(int(h.ip.packed[3]))
                    domain = inventory.network.domain_for_zone(h.zone)
                    ptr_records.append((octet, f"{h.hostname}.{domain}"))
                    managed_octets.add(octet)

            preserved_rev: list[BindZoneRecord] = []
            if rev_origin in snapshot_zones:
                preserved_rev = extract_preserved_ddns_records(
                    snapshot_zones[rev_origin],
                    origin=rev_origin,
                    managed_hostnames=managed_octets,
                    source_path=snap_bundle.paths.get(rev_origin),
                    directory=snap_bundle.directory,
                    file_loader=snap_bundle.loader,
                )

            rev_settings = inventory.network.zones.get(rev_origin)
            rev_body = rev_zone_tpl.render(
                origin=rev_origin,
                ttl=rev_settings.ttl if rev_settings else "1D",
                primary_ns=primary_ns,
                admin_email=admin_email,
                serial=serial,
                nameservers=main_nameservers,
                ptr_records=ptr_records,
                extra_records=rev_settings.extra_records if rev_settings else [],
                preserved_ddns=preserved_rev,
            )
            remote_rev_path = posixpath.join(
                pri_cfg.paths.named_data_dir, "master", f"{rev_origin}.zone"
            )
            manifest.files.append(
                _write_generated_file(
                    output_dir=stage_build_dir,
                    server_name=pri_name,
                    remote_path=remote_rev_path,
                    content=rev_body,
                )
            )
            manifest.serials[rev_origin] = serial
            manifest.preserved_ddns_counts[rev_origin] = len(preserved_rev)

        # Render per-server named.conf, victor-zones.conf, and dhcpd.conf.
        subnet = ipaddress.IPv4Network(inventory.network.subnet_cidr, strict=False)
        dns_servers = [str(ip) for ip in inventory.network.dns_servers]
        if not dns_servers:
            dns_servers = [str(primary_ip), *(str(s) for s in secondary_ips)]

        reserved_hosts = [
            _DhcpHostView(
                dhcp_name=f"{h.hostname}-{h.zone}" if h.zone != "main" else h.hostname,
                hostname=h.hostname,
                mac=h.mac,
                ip=str(h.ip),
                zone=h.zone,
                zone_domain=inventory.network.domain_for_zone(h.zone),
            )
            for h in inventory.hosts
            if h.status != "retired"
            and h.mode == "reserved"
            and h.ip is not None
            and h.mac is not None
        ]
        reserved_hosts.sort(key=lambda item: (ipaddress.IPv4Address(item.ip), item.dhcp_name))

        ddns_zone_names = [z.name for z in all_zones if z.ddns_enabled]
        failover_enabled = bool(secondaries) and bool(inventory.network.dhcp.dynamic_pools)
        if bool(secondaries) and not inventory.network.dhcp.dynamic_pools:
            manifest.warnings.append(
                "No dynamic DHCP pools configured; omitted ISC DHCP failover peer declaration "
                "(dhcpd requires at least one pool per failover peer)."
            )
        allowed_query_cidrs = [str(net) for net in inventory.network.allowed_host_networks()]

        for idx, (srv_name, srv_cfg) in enumerate(server_items):
            my_ip = (
                primary_ip
                if srv_cfg.role == "primary"
                else _resolve_server_ip(srv_name, srv_cfg, inventory, idx)
            )
            peer_ip = (
                (secondary_ips[0] if secondary_ips else primary_ip)
                if srv_cfg.role == "primary"
                else primary_ip
            )
            zones_include_path = posixpath.join(
                srv_cfg.paths.named_include_dir, "victor-zones.conf"
            )

            listen_addrs = ["127.0.0.1", str(my_ip)]
            raw_query = inventory.network.allow_query or ["localhost", *allowed_query_cidrs]
            raw_recursion = (
                inventory.network.allow_recursion
                or inventory.network.allow_query
                or ["localhost", *allowed_query_cidrs]
            )
            allow_query_items = [
                f'key "{item[4:]}"' if item.startswith("key:") else item for item in raw_query
            ]
            allow_recursion_items = [
                f'key "{item[4:]}"' if item.startswith("key:") else item for item in raw_recursion
            ]
            named_content = named_tpl.render(
                role=srv_cfg.role,
                named_data_dir=srv_cfg.paths.named_data_dir,
                adguard_host=srv_cfg.adguard_host,
                adguard_port=srv_cfg.adguard_port,
                listen_on_addrs="; ".join(listen_addrs),
                subnet_cidr=inventory.network.subnet_cidr,
                allowed_query_cidrs=allowed_query_cidrs,
                allow_query_items=allow_query_items,
                allow_recursion_items=allow_recursion_items,
                dnssec_validation=inventory.network.dnssec_validation,
                secondary_ips=[str(s) for s in secondary_ips],
                dnssec_policies=inventory.network.dnssec_policies,
                acls=inventory.network.acls,
                logging=inventory.network.logging,
                controls=inventory.network.controls,
                statistics_channels=inventory.network.statistics_channels,
                ddns_key_include=inventory.network.dhcp.ddns_key_include,
                extra_key_includes=inventory.network.extra_key_includes,
                zones_include_path=zones_include_path,
            )
            manifest.files.append(
                _write_generated_file(
                    output_dir=stage_build_dir,
                    server_name=srv_name,
                    remote_path=srv_cfg.paths.named_conf,
                    content=named_content,
                )
            )

            zones_content = zones_tpl.render(
                role=srv_cfg.role,
                zones=all_zones,
                primary_ip=str(primary_ip),
                secondary_ips=[str(s) for s in secondary_ips],
                ddns_key_name=inventory.network.dhcp.ddns_key_name,
            )
            manifest.files.append(
                _write_generated_file(
                    output_dir=stage_build_dir,
                    server_name=srv_name,
                    remote_path=zones_include_path,
                    content=zones_content,
                )
            )

            dhcpd_content = dhcpd_tpl.render(
                role=srv_cfg.role,
                dhcp=inventory.network.dhcp,
                main_domain=main_domain,
                lab_domain=lab_domain,
                dns_servers_csv=", ".join(dns_servers),
                ddns_key_include=inventory.network.dhcp.ddns_key_include,
                failover_enabled=failover_enabled,
                my_ip=str(my_ip),
                peer_ip=str(peer_ip),
                primary_ip=str(primary_ip),
                ddns_zone_names=ddns_zone_names,
                subnet_network=str(subnet.network_address),
                subnet_netmask=str(subnet.netmask),
                gateway=str(inventory.network.gateway) if inventory.network.gateway else None,
                reserved_hosts=reserved_hosts,
            )
            manifest.files.append(
                _write_generated_file(
                    output_dir=stage_build_dir,
                    server_name=srv_name,
                    remote_path=srv_cfg.paths.dhcpd_conf,
                    content=dhcpd_content,
                )
            )

        if validate:
            manifest.validations.extend(
                _self_audit_generated(
                    config=config, inventory=inventory, output_dir=stage_build_dir
                )
            )
            manifest.validations.extend(
                _run_native_or_docker_validators(
                    config=config,
                    inventory=inventory,
                    output_dir=stage_build_dir,
                    runner=runner or _default_runner,
                    bind9_image=bind9_image,
                    dhcpd_image=dhcpd_image,
                )
            )

            failures = [v for v in manifest.validations if v.status == "fail"]
            if failures:
                summary = "; ".join(f"[{v.server}:{v.name}] {v.detail}" for v in failures)
                raise BuildError(f"Generated config validation failed: {summary}")
            skipped = manifest.missing_native_checks()
            manifest.validations.extend(
                ValidationCheckResult(
                    name=name,
                    server=server,
                    backend="local",
                    status="skipped",
                    detail="Required local validator or usable container runtime unavailable.",
                )
                for server, name in skipped
            )
            manifest.validation_passed = not skipped
            if skipped:
                names = ", ".join(f"{server}:{name}" for server, name in skipped)
                detail = f"Required validators did not run: {names}."
                if require_validation:
                    raise BuildError(f"Validation was required (--require-validation). {detail}")
                manifest.warnings.append(
                    f"{detail} Build marked unvalidated. Deploy requires --allow-unvalidated."
                )

        (stage_build_dir / "build-manifest.json").write_text(
            manifest.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )

        _publish_build(stage_build_dir, target_dir, set(config.servers))
    finally:
        shutil.rmtree(stage_build_dir, ignore_errors=True)

    return manifest
