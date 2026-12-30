"""Bootstrap and merge YAML inventory from a pulled BIND9 + ISC DHCP snapshot."""

from __future__ import annotations

import contextlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from victor.allocator import find_room_for_ip
from victor.audit import resolve_snapshot_id
from victor.config import (
    ServerPaths,
    VictorConfig,
    is_secret_key_path,
    reverse_subnets_for_cidr,
)
from victor.design import add_dhcp_server_design, read_dhcp_design, read_named_design
from victor.inventory import (
    HOSTNAME_RE,
    BindStatementBlockConfig,
    DhcpServiceSettings,
    DnssecPolicyConfig,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    ZoneExtraRecord,
    ZoneKind,
    ZoneSettings,
    carried_root,
    carried_secret_reason,
    inventory_dir_path,
    inventory_exists,
    load_inventory,
    save_carried_files,
    save_inventory,
    validate_inventory_policies,
)
from victor.parsers.bind import (
    BindZoneConfig,
    BindZoneFile,
    FileLoader,
    make_snapshot_file_loader,
    parse_named_conf,
    parse_zone_file,
    resolve_bind_zone_path,
)
from victor.parsers.dhcpd import DhcpConfig, parse_dhcpd_conf


@dataclass
class ImportResult:
    """Summary of an `inventory/` import or merge operation."""

    snapshot_id: str
    inventory_dir: Path
    reserved_hosts: int = 0
    static_hosts: int = 0
    merged_existing_hosts: int = 0
    skipped_ddns_records: int = 0
    ddns_hosts: int = 0
    disabled_hosts: int = 0
    carried_files: int = 0
    extra_records: int = 0
    warnings: list[str] = field(default_factory=list)


def _normalize_label(raw: str, domain: str) -> str | None:
    candidate = raw.strip().lower().rstrip(".")
    suffix = f".{domain.lower()}"
    if candidate.endswith(suffix):
        candidate = candidate[: -len(suffix)]
    candidate = candidate.replace("_", "-")
    candidate = re.sub(r"[^a-z0-9-]", "", candidate).strip("-")
    if not candidate or not HOSTNAME_RE.match(candidate):
        return None
    return candidate


def _free_off_label(base: str, zone: str, taken: set[tuple[str, str]]) -> str:
    """`base`, else `base-off`, `base-off2`, ... : the first name not taken in `zone`."""
    label = base
    n = 1
    while (label, zone) in taken:
        suffix = "-off" if n == 1 else f"-off{n}"
        label = base[: 63 - len(suffix)].rstrip("-") + suffix
        n += 1
    return label


def _dhcp_host_name(host: HostEntry) -> str:
    """Name of the host's dhcpd `host` declaration, as `victor build` writes it."""
    if host.dhcp_name:
        return host.dhcp_name
    return host.hostname if host.zone == "main" else f"{host.hostname}-{host.zone}"


def _pick_source_server(config: VictorConfig) -> str:
    for name, srv in config.servers.items():
        if srv.role == "primary":
            return name
    return next(iter(config.servers))


def _fqdn_owner(fqdn: str, origin: str) -> str:
    clean_fqdn = fqdn.strip().rstrip(".")
    clean_origin = origin.strip().rstrip(".")
    if clean_fqdn == clean_origin or clean_fqdn == "@":
        return "@"
    return f"{clean_fqdn}."


def _direct_zone_child_label(fqdn: str, domain: str) -> str | None:
    """Return normalized label when `fqdn` is an immediate child of `domain`."""
    clean_fqdn = fqdn.strip().lower().rstrip(".")
    clean_domain = domain.strip().lower().rstrip(".")
    suffix = f".{clean_domain}"
    if not clean_fqdn.endswith(suffix):
        return None
    rel = clean_fqdn[: -len(suffix)]
    if not rel or "." in rel:
        return None
    return _normalize_label(rel, domain)


def _qualify_fqdn(name: str, origin: str) -> str:
    """Ensure a DNS hostname/mailbox from a zone file is a trailing-dot FQDN."""
    clean = name.strip()
    clean_origin = origin.strip().rstrip(".")
    if clean == "@":
        return f"{clean_origin}." if clean_origin else "."
    if clean.endswith("."):
        return clean
    return f"{clean}.{clean_origin}." if clean_origin else f"{clean}."


def _build_zone_settings(
    *,
    domain: str,
    zone_file: BindZoneFile | None,
    ddns_enabled: bool,
    zone_decl: BindZoneConfig | None = None,
) -> ZoneSettings:
    if zone_file is None:
        return ZoneSettings(
            name=domain,
            primary_ns=f"ns1.{domain}.",
            admin_email=f"hostmaster.{domain}.",
            serial=1,
            nameservers=[f"ns1.{domain}."],
            ddns_enabled=ddns_enabled,
            dnssec_policy=zone_decl.dnssec_policy if zone_decl else None,
            key_directory=zone_decl.key_directory if zone_decl else None,
            inline_signing=bool(zone_decl.inline_signing) if zone_decl else False,
        )

    apex_origin = domain.strip().lower().rstrip(".")
    nameservers = [
        _qualify_fqdn(r.rdata, domain)
        for r in zone_file.records
        if r.rtype == "NS" and r.fqdn.rstrip(".").lower() == apex_origin
    ]
    return ZoneSettings(
        name=domain,
        ttl=zone_file.default_ttl or "1D",
        primary_ns=(
            _qualify_fqdn(zone_file.soa.mname, domain) if zone_file.soa else f"ns1.{domain}."
        ),
        admin_email=(
            _qualify_fqdn(zone_file.soa.rname, domain) if zone_file.soa else f"hostmaster.{domain}."
        ),
        serial=zone_file.soa.serial if zone_file.soa else 1,
        nameservers=nameservers,
        ddns_enabled=ddns_enabled,
        dnssec_policy=zone_decl.dnssec_policy if zone_decl else None,
        key_directory=zone_decl.key_directory if zone_decl else None,
        inline_signing=bool(zone_decl.inline_signing) if zone_decl else False,
        file=zone_decl.file if zone_decl and zone_decl.file else None,
        refresh=zone_file.soa.refresh if zone_file.soa else "3H",
        retry=zone_file.soa.retry if zone_file.soa else "15M",
        expire=zone_file.soa.expire if zone_file.soa else "1W",
        minimum=zone_file.soa.minimum if zone_file.soa else "1D",
    )


_HOST_BLOCK_RE = re.compile(r"^[ \t]*host[ \t]+\S+[ \t]*\{", re.MULTILINE)


def _carry_dhcpd_conf(
    srv_name: str,
    paths: ServerPaths,
    loader: FileLoader,
    files: dict[str, bytes],
    result: ImportResult,
) -> None:
    """Carry dhcpd.conf when it holds no host blocks and includes the hosts file victor writes."""
    text = loader(paths.dhcpd_conf)
    if text is None:
        result.warnings.append(f"[{srv_name}] {paths.dhcpd_conf} missing: not carried.")
        return
    problem = _dhcpd_conf_carry_problem(srv_name, paths, text)
    if problem is not None:
        result.warnings.append(f"[{srv_name}] dhcpd.conf not carried: {problem}")
        return
    files[paths.dhcpd_conf] = text.encode()


def _dhcpd_conf_carry_problem(srv_name: str, paths: ServerPaths, text: str) -> str | None:
    """Why dhcpd.conf cannot be carried verbatim (a sentence), or None when it can."""
    if paths.dhcpd_include is None:
        return (
            f"set servers.{srv_name}.paths.dhcpd_include "
            "to the file that holds the host reservations."
        )
    if _HOST_BLOCK_RE.search(text):
        return f"it holds host blocks itself (move them to {paths.dhcpd_include})."
    if paths.dhcpd_include not in _INCLUDE_RE.findall(text):
        return f"it does not include {paths.dhcpd_include}."
    reason = carried_secret_reason(paths.dhcpd_conf, text.encode())
    if reason is not None:
        return f"{reason}."
    return None


def _import_live_design(
    config: VictorConfig,
    network: NetworkInventory,
    *,
    snapshot_root: Path,
    source_server: str,
    source_dhcp: DhcpConfig,
    managed_zones: set[str],
    warnings: list[str],
) -> None:
    """Fill `network.servers` and the shared DHCP design from every server's live files."""
    source_paths = config.servers[source_server].paths
    known = {p for p in (network.dhcp.ddns_key_include, source_paths.dhcpd_include) if p}
    read_dhcp_design(
        network.dhcp,
        source_dhcp,
        main_cidr=network.subnet_cidr,
        lab_subnets={cidr: ez.domain for ez in network.extra_zones for cidr in ez.subnets},
        dns_servers=[str(ip) for ip in network.dns_servers],
        known_includes=known,
        warnings=warnings,
    )
    for name, server in config.servers.items():
        loader = make_snapshot_file_loader(snapshot_root / name / "files")
        named_text = loader(server.paths.named_conf)
        dhcp_text = loader(server.paths.dhcpd_conf)
        if named_text is None or dhcp_text is None:
            warnings.append(f"[{name}] named.conf or dhcpd.conf missing: live design not read.")
            continue
        for path, text in (
            (server.paths.named_conf, named_text),
            (server.paths.dhcpd_conf, dhcp_text),
        ):
            if any("\\" in line.split("#", 1)[0] for line in text.splitlines()):
                warnings.append(f"[{name}] {path} has a backslash: check that value in the diff.")
        named = parse_named_conf(
            named_text, source_path=server.paths.named_conf, file_loader=loader
        )
        design = read_named_design(
            named,
            server=name,
            role=server.role,
            managed_zones=managed_zones,
            warnings=warnings,
        )
        add_dhcp_server_design(
            design,
            parse_dhcpd_conf(dhcp_text, source_path=server.paths.dhcpd_conf, file_loader=loader),
            server=name,
            shared_globals=network.dhcp.global_statements,
            warnings=warnings,
        )
        network.servers[name] = design
        if name == source_server:
            for settings in network.zones.values():
                decl = named.zones.get(settings.name.lower().rstrip("."))
                if decl is not None:
                    settings.checkds = decl.checkds


_INCLUDE_RE = re.compile(r'^[ \t]*include[ \t]+"([^"]+)"[ \t]*;', re.MULTILINE)


def _collect_carried_files(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str,
    managed_zone_names: set[str],
    result: ImportResult,
) -> dict[str, dict[str, bytes]]:
    """Per server: named.conf, its include files and unmanaged zone data files, verbatim."""
    out: dict[str, dict[str, bytes]] = {}
    for srv_name, srv_cfg in config.servers.items():
        files_root = base_dir / config.workspace.snapshots_dir / snapshot_id / srv_name / "files"
        if not files_root.is_dir():
            result.warnings.append(f"[{srv_name}] no snapshot files: nothing carried.")
            continue
        loader = make_snapshot_file_loader(files_root)
        files: dict[str, bytes] = {}
        if config.network.carry_live_dhcpd_conf:
            _carry_dhcpd_conf(srv_name, srv_cfg.paths, loader, files, result)
        if not (config.network.carry_live_named_conf or config.network.import_live_design):
            out[srv_name] = files
            continue
        named_path = srv_cfg.paths.named_conf
        named_text = loader(named_path)
        if named_text is None:
            result.warnings.append(f"[{srv_name}] {named_path} missing: named.conf not carried.")
            out[srv_name] = files
            continue
        if config.network.carry_live_named_conf:
            files[named_path] = named_text.encode()
        for inc in _INCLUDE_RE.findall(named_text):
            inc_text = loader(inc)
            if inc_text is None:
                result.warnings.append(
                    f"[{srv_name}] include {inc} is not in the snapshot: it stays on the server."
                )
                continue
            reason = carried_secret_reason(inc, inc_text.encode())
            if reason is not None:
                result.warnings.append(f"[{srv_name}] include {inc} not carried: {reason}.")
                continue
            files[inc] = inc_text.encode()
        named_cfg = parse_named_conf(named_text, source_path=named_path, file_loader=loader)
        for z_name, z_cfg in named_cfg.zones.items():
            if z_name.lower().rstrip(".") in managed_zone_names or not z_cfg.file:
                continue
            if z_cfg.zone_type not in ("master", "primary", "hint"):
                continue
            z_path = resolve_bind_zone_path(z_cfg.file, named_cfg.directory)
            z_text = loader(z_path)
            if z_text is None:
                result.warnings.append(
                    f"[{srv_name}] data file {z_path} of unmanaged zone '{z_name}' is not in the "
                    "snapshot: it stays on the server."
                )
                continue
            files.setdefault(z_path, z_text.encode())
        out[srv_name] = files
    return out


def import_snapshot_to_inventory(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str | None = None,
    force: bool = False,
    merge: bool = False,
    allow_missing_includes: bool = False,
) -> ImportResult:
    """Parse the pulled primary snapshot into schema-validated `inventory/*.yaml`."""
    inv_dir = inventory_dir_path(config, base_dir)
    if inventory_exists(inv_dir) and not force and not merge:
        raise FileExistsError(
            f"Inventory already exists at {inv_dir}. "
            "Pass --merge to add new hosts or --force to overwrite."
        )

    resolved_id = resolve_snapshot_id(base_dir, config, snapshot_id)
    source_server = _pick_source_server(config)
    server_cfg = config.servers[source_server]
    files_root = base_dir / config.workspace.snapshots_dir / resolved_id / source_server / "files"
    if not files_root.is_dir():
        raise FileNotFoundError(
            f"Snapshot '{resolved_id}' does not contain files for '{source_server}'."
        )

    loader = make_snapshot_file_loader(files_root)
    result = ImportResult(snapshot_id=resolved_id, inventory_dir=inv_dir)

    named_text = loader(server_cfg.paths.named_conf)
    named_cfg = (
        parse_named_conf(named_text, source_path=server_cfg.paths.named_conf, file_loader=loader)
        if named_text is not None
        else None
    )
    if named_cfg is None:
        result.warnings.append(f"Missing {server_cfg.paths.named_conf} in snapshot.")
    else:
        if named_cfg.unmodeled_statements:
            joined = ", ".join(named_cfg.unmodeled_statements)
            result.warnings.append(
                f"Unmodeled named.conf statement(s) ({joined}) are not preserved by `victor build` "
                "(which replaces /etc/named.conf wholesale)."
            )
        if named_cfg.duplicate_view_zones:
            joined_dup = ", ".join(named_cfg.duplicate_view_zones)
            result.warnings.append(
                f"Zone(s) ({joined_dup}) appear in multiple named.conf views; "
                "using the first view declaration."
            )

    dhcp_text = loader(server_cfg.paths.dhcpd_conf)
    dhcp_cfg: DhcpConfig = (
        parse_dhcpd_conf(dhcp_text, source_path=server_cfg.paths.dhcpd_conf, file_loader=loader)
        if dhcp_text is not None
        else DhcpConfig()
    )
    if dhcp_text is None:
        result.warnings.append(f"Missing {server_cfg.paths.dhcpd_conf} in snapshot.")

    main_domain = config.network.main_domain.rstrip(".")
    lab_domain = config.network.lab_domain.rstrip(".")
    zone_pairs: list[tuple[ZoneKind, str]] = [
        ("main", main_domain),
        ("lab", lab_domain),
    ]
    for ez in config.network.extra_zones:
        if ez.domain not in (main_domain, lab_domain):
            zone_pairs.append((ez.domain, ez.domain))

    zone_decls: dict[ZoneKind, BindZoneConfig | None] = {}
    zone_files: dict[ZoneKind, BindZoneFile | None] = {}
    missing_zone_includes: list[tuple[str, str]] = []
    for zone_key, domain in zone_pairs:
        z_cfg = named_cfg.zones.get(domain.lower().rstrip(".")) if named_cfg is not None else None
        zone_decls[zone_key] = z_cfg
        zone_files[zone_key] = None
        if z_cfg is not None and z_cfg.file:
            z_path = resolve_bind_zone_path(
                z_cfg.file, named_cfg.directory if named_cfg else "/var/lib/named"
            )
            z_text = loader(z_path)
            if z_text is not None:
                parsed_zf = parse_zone_file(
                    z_text,
                    origin=domain,
                    source_path=z_path,
                    directory=named_cfg.directory if named_cfg else None,
                    file_loader=loader,
                )
                zone_files[zone_key] = parsed_zf
                for inc_path in parsed_zf.missing_includes:
                    missing_zone_includes.append((domain, inc_path))
                for warn in parsed_zf.warnings:
                    result.warnings.append(f"[{domain}] {warn}")
            else:
                result.warnings.append(f"Zone file {z_path} for '{domain}' missing.")

    # Network & DHCP metadata
    gateway: ipaddress.IPv4Address | None = None
    dynamic_pools: list[DynamicPoolDef] = []
    matching_subnet = next(
        (s for s in dhcp_cfg.subnets if s.cidr == config.network.subnet_cidr),
        dhcp_cfg.subnets[0] if dhcp_cfg.subnets else None,
    )
    candidate_routers = (
        matching_subnet.routers if matching_subnet and matching_subnet.routers else dhcp_cfg.routers
    )
    for router in candidate_routers:
        try:
            gateway = ipaddress.IPv4Address(router)
            break
        except ipaddress.AddressValueError:
            continue
    if matching_subnet is not None:
        for pool in matching_subnet.pools:
            for start_s, end_s in pool.ranges:
                try:
                    dynamic_pools.append(
                        DynamicPoolDef(
                            start=ipaddress.IPv4Address(start_s),
                            end=ipaddress.IPv4Address(end_s),
                            statements=(
                                list(pool.statements) if config.network.import_live_design else []
                            ),
                        )
                    )
                except ipaddress.AddressValueError:
                    result.warnings.append(f"Skipped invalid DHCP range {start_s}-{end_s}.")

    dns_servers: list[ipaddress.IPv4Address] = []
    for srv in dhcp_cfg.domain_name_servers:
        try:
            dns_servers.append(ipaddress.IPv4Address(srv))
        except ipaddress.AddressValueError:
            continue

    ddns_style: Literal["interim", "standard", "none"]
    if dhcp_cfg.ddns_update_style == "standard":
        ddns_style = "standard"
    elif dhcp_cfg.ddns_update_style == "none":
        ddns_style = "none"
    else:
        ddns_style = "interim"

    ddns_key_name = (
        next((z.key for z in dhcp_cfg.zones if z.key), None)
        or (dhcp_cfg.keys[0] if dhcp_cfg.keys else None)
        or (named_cfg.keys[0] if named_cfg and named_cfg.keys else None)
    )
    ddns_key_include = (dhcp_cfg.key_includes[0] if dhcp_cfg.key_includes else None) or (
        named_cfg.key_includes[0] if named_cfg and named_cfg.key_includes else None
    )

    dhcp_settings = DhcpServiceSettings(
        authoritative=dhcp_cfg.authoritative,
        ddns_update_style=ddns_style,
        ddns_key_name=ddns_key_name,
        ddns_key_include=ddns_key_include,
        dynamic_pools=dynamic_pools,
    )
    if dhcp_cfg.failover_peers:
        peer = next(iter(dhcp_cfg.failover_peers.values()))
        dhcp_settings.failover_peer_name = peer.name
        if peer.port is not None:
            dhcp_settings.failover_port = peer.port
        if peer.max_response_delay is not None:
            dhcp_settings.max_response_delay = peer.max_response_delay
        if peer.max_unacked_updates is not None:
            dhcp_settings.max_unacked_updates = peer.max_unacked_updates
        if peer.load_balance_max_seconds is not None:
            dhcp_settings.load_balance_max_seconds = peer.load_balance_max_seconds
        if peer.mclt is not None:
            dhcp_settings.mclt = peer.mclt
        if peer.split is not None:
            dhcp_settings.split = peer.split

    zone_settings: dict[str, ZoneSettings] = {
        zone_key: _build_zone_settings(
            domain=domain,
            zone_file=zone_files[zone_key],
            ddns_enabled=(
                domain in config.network.ddns_zones
                or any(ez.domain == domain and ez.ddns_enabled for ez in config.network.extra_zones)
            ),
            zone_decl=zone_decls.get(zone_key),
        )
        for zone_key, domain in zone_pairs
    }

    # Index A records by IP across zone files to aid zone detection for DHCP reservations.
    zone_ip_sets: dict[ZoneKind, set[ipaddress.IPv4Address]] = {
        zone_key: set() for zone_key, _ in zone_pairs
    }
    for z_key, target_set in zone_ip_sets.items():
        zf = zone_files[z_key]
        if zf is None:
            continue
        for rec in zf.records:
            if rec.rtype == "A":
                with contextlib.suppress(ipaddress.AddressValueError):
                    target_set.add(ipaddress.IPv4Address(rec.rdata.strip()))

    allowed_nets = [
        ipaddress.IPv4Network(c, strict=False) for c in config.network.all_managed_cidrs()
    ]
    extra_zone_subnets: dict[str, list[ipaddress.IPv4Network]] = {
        ez.domain: [ipaddress.IPv4Network(c, strict=False) for c in ez.subnets]
        for ez in config.network.extra_zones
    }

    def _zone_for(raw_name: str, addr: ipaddress.IPv4Address) -> tuple[ZoneKind, str]:
        """Zone of a DHCP reservation: by its name's domain, the zone A records, or subnets."""
        clean_raw = raw_name.lower().rstrip(".")
        for z_key, domain in reversed(zone_pairs):
            if clean_raw.endswith(f".{domain.lower()}") or (
                z_key != "main" and addr in zone_ip_sets[z_key] and addr not in zone_ip_sets["main"]
            ):
                if z_key != "main":
                    return z_key, domain
                break
        for ez_domain, ez_nets in extra_zone_subnets.items():
            if any(addr in n for n in ez_nets):
                return ez_domain, ez_domain
        return "main", main_domain

    imported_hosts: list[HostEntry] = []
    hosts_by_ip: dict[ipaddress.IPv4Address, HostEntry] = {}
    hosts_by_key: dict[tuple[str, ZoneKind], HostEntry] = {}
    seen_macs: set[str] = set()

    # 1. Import DHCP static reservations.
    keep_dhcp_blocks = config.network.carry_live_dhcpd_conf or config.network.import_live_design
    for res in dhcp_cfg.hosts:
        if not res.fixed_addresses and keep_dhcp_blocks and res.mac is not None:
            # A host block without an address (options for one device): kept as a DHCP-only entry.
            free_label = _normalize_label(
                res.ddns_hostname or res.hostname or res.name, main_domain
            )
            if free_label is None or (free_label, "main") in hosts_by_key or res.mac in seen_macs:
                result.warnings.append(f"Skipped DHCP host '{res.name}' without fixed-address.")
                continue
            free_entry = HostEntry(
                hostname=free_label,
                zone="main",
                mac=res.mac,
                mode="dynamic",
                status="active",
                source="import",
                dns="ddns",
                dhcp_name=res.name if res.name != free_label else None,
                dhcp_statements=list(res.statements),
            )
            imported_hosts.append(free_entry)
            hosts_by_key[(free_label, "main")] = free_entry
            seen_macs.add(res.mac)
            continue
        if not res.fixed_addresses:
            result.warnings.append(f"Skipped DHCP host '{res.name}' without fixed-address.")
            continue
        try:
            addr = ipaddress.IPv4Address(res.fixed_addresses[0])
        except ipaddress.AddressValueError:
            result.warnings.append(
                f"Skipped DHCP host '{res.name}' with non-IPv4 fixed-address "
                f"'{res.fixed_addresses[0]}'."
            )
            continue

        if not any(addr in net for net in allowed_nets):
            result.warnings.append(
                f"Skipped DHCP host '{res.name}' ({addr}) outside configured subnets."
            )
            continue

        raw_name = res.ddns_hostname or res.hostname or res.name
        zone_choice, domain_for_zone = _zone_for(raw_name, addr)

        label = _normalize_label(raw_name, domain_for_zone) or _normalize_label(
            res.name, domain_for_zone
        )
        if label is None:
            result.warnings.append(f"Skipped DHCP host '{res.name}' (invalid DNS hostname).")
            continue

        if res.mac is None:
            result.warnings.append(f"Skipped DHCP host '{res.name}' without MAC address.")
            continue
        if res.mac in seen_macs or addr in hosts_by_ip or (label, zone_choice) in hosts_by_key:
            result.warnings.append(
                f"Skipped duplicate DHCP reservation '{label}' ({addr}, {res.mac})."
            )
            continue

        default_dhcp_name = label if zone_choice == "main" else f"{label}-{zone_choice}"
        entry = HostEntry(
            hostname=label,
            zone=zone_choice,
            ip=addr,
            mac=res.mac,
            mode="reserved",
            status="active",
            source="import",
            dhcp_name=(res.name if keep_dhcp_blocks and res.name != default_dhcp_name else None),
            dhcp_statements=list(res.statements) if keep_dhcp_blocks else None,
        )
        imported_hosts.append(entry)
        hosts_by_ip[addr] = entry
        hosts_by_key[(label, zone_choice)] = entry
        seen_macs.add(res.mac)
        result.reserved_hosts += 1

    # 2. Import static DNS A records (excluding DDNS DHCID dynamic leases) + preserve extra records.
    static_a_hosts: set[int] = set()
    for z_key, domain in zone_pairs:
        zf = zone_files[z_key]
        if zf is None:
            continue
        dhcid_fqdns = {r.fqdn for r in zf.records if r.rtype == "DHCID"}

        clean_domain = domain.strip().lower().rstrip(".")
        for rec in zf.records:
            if rec.rtype == "SOA" or (
                rec.rtype == "NS" and rec.fqdn.rstrip(".").lower() == clean_domain
            ):
                continue
            if rec.fqdn in dhcid_fqdns and rec.rtype in ("A", "AAAA", "DHCID", "TXT"):
                if rec.rtype == "A":
                    result.skipped_ddns_records += 1
                continue

            if rec.rtype == "A":
                try:
                    addr = ipaddress.IPv4Address(rec.rdata.strip())
                except ipaddress.AddressValueError:
                    zone_settings[z_key].extra_records.append(
                        ZoneExtraRecord(
                            owner=_fqdn_owner(rec.fqdn, domain),
                            ttl=rec.ttl,
                            rtype=rec.rtype,
                            rdata=rec.rdata,
                        )
                    )
                    result.extra_records += 1
                    continue

                simple_label = _direct_zone_child_label(rec.fqdn, domain)
                in_managed_net = any(addr in net for net in allowed_nets)
                if not in_managed_net or simple_label is None:
                    zone_settings[z_key].extra_records.append(
                        ZoneExtraRecord(
                            owner=_fqdn_owner(rec.fqdn, domain),
                            ttl=rec.ttl,
                            rtype=rec.rtype,
                            rdata=rec.rdata,
                        )
                    )
                    result.extra_records += 1
                    continue

                if addr in hosts_by_ip:
                    existing_host = hosts_by_ip[addr]
                    if existing_host.zone == z_key and existing_host.hostname == simple_label:
                        # The live zone has a static A for this reservation: victor writes it.
                        static_a_hosts.add(id(existing_host))
                        existing_host.ttl = rec.ttl
                    elif existing_host.zone == z_key:
                        # A second name for the same address stays an A record (a CNAME may not be
                        # an MX/NS target, and the live zone chose A).
                        zone_settings[z_key].extra_records.append(
                            ZoneExtraRecord(
                                owner=_fqdn_owner(rec.fqdn, domain),
                                ttl=rec.ttl,
                                rtype=rec.rtype,
                                rdata=rec.rdata,
                            )
                        )
                        result.extra_records += 1
                    else:
                        zone_settings[z_key].extra_records.append(
                            ZoneExtraRecord(
                                owner=_fqdn_owner(rec.fqdn, domain),
                                ttl=rec.ttl,
                                rtype=rec.rtype,
                                rdata=rec.rdata,
                            )
                        )
                        result.extra_records += 1
                        result.warnings.append(
                            f"Preserved A record '{rec.fqdn}' ({addr}) as extra record in "
                            f"'{z_key}': IP already assigned to '{existing_host.hostname}' "
                            f"({existing_host.zone})."
                        )
                    continue

                if (simple_label, z_key) in hosts_by_key:
                    zone_settings[z_key].extra_records.append(
                        ZoneExtraRecord(
                            owner=_fqdn_owner(rec.fqdn, domain),
                            ttl=rec.ttl,
                            rtype=rec.rtype,
                            rdata=rec.rdata,
                        )
                    )
                    result.extra_records += 1
                    continue

                static_entry = HostEntry(
                    hostname=simple_label,
                    zone=z_key,
                    ip=addr,
                    mode="static",
                    status="active",
                    source="import",
                    ttl=rec.ttl,
                )
                imported_hosts.append(static_entry)
                hosts_by_ip[addr] = static_entry
                hosts_by_key[(simple_label, z_key)] = static_entry
                result.static_hosts += 1
            elif rec.rtype == "CNAME":
                alias_label = _direct_zone_child_label(rec.fqdn, domain)
                raw_target = rec.rdata.strip().rstrip(".")
                target_label = (
                    _direct_zone_child_label(raw_target, domain)
                    if "." in raw_target
                    else _normalize_label(raw_target, domain)
                )
                target_host = hosts_by_key.get((target_label, z_key)) if target_label else None
                if (
                    alias_label is not None
                    and target_host is not None
                    and rec.ttl is None
                    and alias_label != target_host.hostname
                    and alias_label not in target_host.aliases
                ):
                    target_host.aliases.append(alias_label)
                else:
                    zone_settings[z_key].extra_records.append(
                        ZoneExtraRecord(
                            owner=_fqdn_owner(rec.fqdn, domain),
                            ttl=rec.ttl,
                            rtype=rec.rtype,
                            rdata=rec.rdata,
                        )
                    )
                    result.extra_records += 1
            else:
                zone_settings[z_key].extra_records.append(
                    ZoneExtraRecord(
                        owner=_fqdn_owner(rec.fqdn, domain),
                        ttl=rec.ttl,
                        rtype=rec.rtype,
                        rdata=rec.rdata,
                    )
                )
                result.extra_records += 1

    for entry in imported_hosts:
        if entry.mode == "reserved" and id(entry) not in static_a_hosts:
            entry.dns = "ddns"
            result.ddns_hosts += 1

    # 3. Preserve non-host records from any reverse PTR zones in the snapshot.
    static_by_ip = {str(h.ip): h for h in imported_hosts if h.dns == "static" and h.ip is not None}
    ptr_seen: set[str] = set()
    if named_cfg is not None:
        host_ip_strs = set(static_by_ip)
        for z_name, z_cfg in named_cfg.zones.items():
            if not z_name.endswith(".in-addr.arpa") or not z_cfg.file:
                continue
            rev_path = resolve_bind_zone_path(z_cfg.file, named_cfg.directory)
            rev_text = loader(rev_path)
            if rev_text is None:
                continue
            rev_zf = parse_zone_file(
                rev_text,
                origin=z_name,
                source_path=rev_path,
                directory=named_cfg.directory,
                file_loader=loader,
            )
            for inc_path in rev_zf.missing_includes:
                missing_zone_includes.append((z_name, inc_path))
            for warn in rev_zf.warnings:
                result.warnings.append(f"[{z_name}] {warn}")
            rev_dhcid = {r.fqdn for r in rev_zf.records if r.rtype == "DHCID"}
            rev_settings = _build_zone_settings(
                domain=z_name,
                zone_file=rev_zf,
                ddns_enabled=bool(config.network.ddns_zones),
                zone_decl=z_cfg,
            )
            clean_rev = z_name.strip().lower().rstrip(".")
            for rec in rev_zf.records:
                if rec.rtype == "SOA" or (
                    rec.rtype == "NS" and rec.fqdn.rstrip(".").lower() == clean_rev
                ):
                    continue
                if rec.fqdn in rev_dhcid:
                    continue
                if rec.rtype == "PTR":
                    # A PTR that victor would write itself (same name, same TTL) is not kept twice.
                    parts = rec.fqdn.rstrip(".").removesuffix(".in-addr.arpa").split(".")
                    ip_s = ".".join(reversed(parts)) if len(parts) == 4 else ""
                    if ip_s in host_ip_strs and ip_s not in ptr_seen:
                        h = static_by_ip[ip_s]
                        h_domain = dict(zone_pairs).get(h.zone, h.zone)
                        want = f"{h.hostname}.{h_domain}".lower().rstrip(".")
                        got = _qualify_fqdn(rec.rdata.strip(), z_name).lower().rstrip(".")
                        if got == want and rec.ttl == h.ttl:
                            ptr_seen.add(ip_s)
                            continue
                rev_settings.extra_records.append(
                    ZoneExtraRecord(
                        owner=_fqdn_owner(rec.fqdn, z_name),
                        ttl=rec.ttl,
                        rtype=rec.rtype,
                        rdata=rec.rdata,
                    )
                )
                result.extra_records += 1
            zone_settings[z_name] = rev_settings

    for ip_s, h in static_by_ip.items():
        if ip_s not in ptr_seen:
            h.ptr = False

    # 4. Switched-off reservations (`#<tag> host NAME { ... }` comment lines): kept as retired
    # hosts with `dhcp_disabled`, block written as is, so the build writes the same comment line.
    # They make no DNS records and do not clash with active hosts on address or MAC; only the
    # inventory name must be unique, so a taken name gets an `-off` suffix (dhcp_name keeps the
    # original). A commented host in a dhcpd.conf that is carried verbatim stays there instead.
    dhcpd_conf_carried = (
        config.network.carry_live_dhcpd_conf
        and dhcp_text is not None
        and _dhcpd_conf_carry_problem(source_server, server_cfg.paths, dhcp_text) is None
    )
    taken_names = {(h.hostname, h.zone) for h in imported_hosts}
    for note in dhcp_cfg.skipped_disabled_hosts:
        if dhcpd_conf_carried and note.startswith(f"{server_cfg.paths.dhcpd_conf}:"):
            continue
        result.warnings.append(
            f"Comment line looks like a switched-off DHCP host but is not kept: {note}."
        )
    for res in dhcp_cfg.disabled_hosts:
        if dhcpd_conf_carried and res.source_file == server_cfg.paths.dhcpd_conf:
            continue
        off_addr: ipaddress.IPv4Address | None = None
        if res.fixed_addresses:
            try:
                off_addr = ipaddress.IPv4Address(res.fixed_addresses[0])
            except ipaddress.AddressValueError:
                result.warnings.append(
                    f"Skipped switched-off DHCP host '{res.name}' with non-IPv4 fixed-address "
                    f"'{res.fixed_addresses[0]}'."
                )
                continue
            if not any(off_addr in net for net in allowed_nets):
                result.warnings.append(
                    f"Skipped switched-off DHCP host '{res.name}' ({off_addr}) outside "
                    "configured subnets."
                )
                continue
        raw_name = res.ddns_hostname or res.hostname or res.name
        off_zone, off_domain = (
            _zone_for(raw_name, off_addr) if off_addr is not None else ("main", main_domain)
        )
        base_label = _normalize_label(raw_name, off_domain) or _normalize_label(
            res.name, off_domain
        )
        if base_label is None:
            result.warnings.append(
                f"Skipped switched-off DHCP host '{res.name}' (invalid DNS hostname)."
            )
            continue
        off_label = _free_off_label(base_label, off_zone, taken_names)
        default_dhcp_name = off_label if off_zone == "main" else f"{off_label}-{off_zone}"
        try:
            off_entry = HostEntry(
                hostname=off_label,
                zone=off_zone,
                ip=off_addr,
                mac=res.mac,
                mode="reserved" if off_addr is not None else "dynamic",
                status="retired",
                source="import",
                dns="ddns",
                dhcp_name=res.name if res.name != default_dhcp_name else None,
                dhcp_statements=list(res.statements),
                dhcp_disabled=res.disabled_tag or "",
            )
        except ValidationError as exc:
            # A comment line must never abort the import.
            first = exc.errors()[0].get("msg", "invalid") if exc.errors() else "invalid"
            result.warnings.append(
                f"Skipped switched-off DHCP host '{res.name}' ({res.source_file}): {first}"
            )
            continue
        imported_hosts.append(off_entry)
        taken_names.add((off_label, off_zone))
        result.disabled_hosts += 1

    if missing_zone_includes and not allow_missing_includes:
        key_missing = [(z, inc) for z, inc in missing_zone_includes if is_secret_key_path(inc)]
        other_missing = [
            (z, inc) for z, inc in missing_zone_includes if not is_secret_key_path(inc)
        ]
        err_parts: list[str] = []
        if key_missing:
            key_details = "; ".join(f"{z} -> {inc}" for z, inc in key_missing)
            err_parts.append(
                f"Snapshot skips legacy/secret key zone $INCLUDE file(s): {key_details}. "
                "`victor pull` keeps key files off Git (`legacy_dnskey` in `victor audit`); "
                "migrate the zone to `dnssec-policy` (and remove the legacy $INCLUDE), or pass "
                "--allow-missing-includes to import anyway."
            )
        if other_missing:
            other_details = "; ".join(f"{z} -> {inc}" for z, inc in other_missing)
            err_parts.append(
                f"Snapshot is missing zone $INCLUDE file(s): {other_details}. "
                "Re-run `victor pull` or pass --allow-missing-includes to import anyway."
            )
        raise ValueError(" ".join(err_parts))

    dnssec_policies_inv = (
        {
            pol_name: DnssecPolicyConfig(statements=list(pol.statements))
            for pol_name, pol in named_cfg.dnssec_policies.items()
        }
        if named_cfg is not None
        else {}
    )
    acls_inv = (
        {
            acl_name: BindStatementBlockConfig(statements=list(acl.statements))
            for acl_name, acl in named_cfg.acls.items()
        }
        if named_cfg is not None
        else {}
    )
    logging_inv = (
        BindStatementBlockConfig(statements=list(named_cfg.logging.statements))
        if named_cfg is not None and named_cfg.logging is not None
        else None
    )
    controls_inv = (
        BindStatementBlockConfig(statements=list(named_cfg.controls.statements))
        if named_cfg is not None and named_cfg.controls is not None
        else None
    )
    stats_inv = (
        BindStatementBlockConfig(statements=list(named_cfg.statistics_channels.statements))
        if named_cfg is not None and named_cfg.statistics_channels is not None
        else None
    )
    extra_key_includes = (
        list(dict.fromkeys(k for k in named_cfg.key_includes if k != ddns_key_include))
        if named_cfg is not None
        else []
    )
    dnssec_val_map: dict[str, Literal["auto", "yes", "no"]] = {
        "auto": "auto",
        "yes": "yes",
        "no": "no",
    }
    dnssec_validation_val: Literal["auto", "yes", "no"] = (
        dnssec_val_map.get(named_cfg.dnssec_validation or "", "auto")
        if named_cfg is not None
        else "auto"
    )
    network_inv = NetworkInventory(
        subnet_cidr=config.network.subnet_cidr,
        gateway=gateway,
        main_domain=main_domain,
        lab_domain=lab_domain,
        dns_servers=dns_servers,
        ddns_zones=list(config.network.ddns_zones),
        extra_zones=list(config.network.extra_zones),
        dnssec_policies=dnssec_policies_inv,
        acls=acls_inv,
        logging=logging_inv,
        controls=controls_inv,
        statistics_channels=stats_inv,
        dnssec_validation=dnssec_validation_val,
        allow_query=list(named_cfg.allow_query) if named_cfg is not None else [],
        allow_recursion=list(named_cfg.allow_recursion) if named_cfg is not None else [],
        extra_key_includes=extra_key_includes,
        dhcp=dhcp_settings,
        zones=zone_settings,
        # Live child-zone NS records (if any) were imported as extra records above.
        auto_delegations=False,
    )

    managed_zone_names = {domain.lower().rstrip(".") for _, domain in zone_pairs}
    for cidr in config.network.all_managed_cidrs():
        managed_zone_names.update(origin for origin, _ in reverse_subnets_for_cidr(cidr))
    if config.network.import_live_design:
        _import_live_design(
            config,
            network_inv,
            snapshot_root=base_dir / config.workspace.snapshots_dir / resolved_id,
            source_server=source_server,
            source_dhcp=dhcp_cfg,
            managed_zones=managed_zone_names,
            warnings=result.warnings,
        )

    if merge and inventory_exists(inv_dir):
        existing = load_inventory(inv_dir)
        merged_hosts = list(existing.hosts)
        result.merged_existing_hosts = len(merged_hosts)

        ex_names = {(h.hostname, h.zone) for h in merged_hosts}
        ex_ips = {h.ip for h in merged_hosts if h.status != "retired" and h.ip is not None}
        ex_macs = {h.mac for h in merged_hosts if h.status != "retired" and h.mac is not None}

        final_reserved = 0
        final_static = 0
        final_disabled = 0
        existing_off = {
            (h.mac, _dhcp_host_name(h), h.dhcp_disabled)
            for h in merged_hosts
            if h.dhcp_disabled is not None
        }
        existing_active = {
            _dhcp_host_name(h): h for h in merged_hosts if h.status != "retired" and h.mac
        }
        live_active_names = {
            _dhcp_host_name(h) for h in imported_hosts if h.status != "retired" and h.mac
        }
        for candidate in imported_hosts:
            if candidate.dhcp_disabled is not None:
                # Switched-off reservation: skip it when the inventory already has it (or keeps
                # that dhcpd host active), else add it under a free name.
                dhcp_name = _dhcp_host_name(candidate)
                if (candidate.mac, dhcp_name, candidate.dhcp_disabled) in existing_off:
                    continue
                active = existing_active.get(dhcp_name)
                if active is not None and dhcp_name not in live_active_names:
                    result.warnings.append(
                        f"DHCP host '{dhcp_name}' is switched off live "
                        f"('#{candidate.dhcp_disabled} host ...') but active in the inventory as "
                        f"'{active.hostname}' ({active.zone}): kept active, so the build writes "
                        "it as an active reservation. Retire it with dhcp_disabled if the live "
                        "file is right."
                    )
                    continue
                new_label = _free_off_label(candidate.hostname, candidate.zone, ex_names)
                if new_label != candidate.hostname:
                    candidate.hostname = new_label
                    if _dhcp_host_name(candidate) != dhcp_name:
                        candidate.dhcp_name = dhcp_name
                merged_hosts.append(candidate)
                ex_names.add((candidate.hostname, candidate.zone))
                existing_off.add((candidate.mac, dhcp_name, candidate.dhcp_disabled))
                final_disabled += 1
                continue
            if (candidate.hostname, candidate.zone) in ex_names:
                continue
            if candidate.ip is not None and candidate.ip in ex_ips:
                continue
            if candidate.mac is not None and candidate.mac in ex_macs:
                continue
            merged_hosts.append(candidate)
            ex_names.add((candidate.hostname, candidate.zone))
            if candidate.ip is not None:
                ex_ips.add(candidate.ip)
            if candidate.mac is not None:
                ex_macs.add(candidate.mac)
            if candidate.mode == "reserved":
                final_reserved += 1
            else:
                final_static += 1

        result.reserved_hosts = final_reserved
        result.static_hosts = final_static
        result.disabled_hosts = final_disabled
        inventory = Inventory(
            network=existing.network if (inv_dir / "network.yaml").is_file() else network_inv,
            rooms=existing.rooms,
            hosts=merged_hosts,
        )
    else:
        inventory = Inventory(network=network_inv, rooms={}, hosts=imported_hosts)

    for host in inventory.hosts:
        if host.room is None and host.ip is not None:
            host.room = find_room_for_ip(inventory, host.ip)

    save_inventory(inventory, inv_dir)

    carried = (
        {}
        if not (
            config.network.carry_live_named_conf
            or config.network.carry_live_dhcpd_conf
            or config.network.import_live_design
        )
        else _collect_carried_files(
            config,
            base_dir=base_dir,
            snapshot_id=resolved_id,
            managed_zone_names=managed_zone_names,
            result=result,
        )
    )
    for srv_name, files in carried.items():
        if merge and carried_root(inv_dir, srv_name).is_dir():
            result.warnings.append(
                f"[{srv_name}] kept the existing carried files (merge); use --force to re-carry."
            )
            continue
        save_carried_files(inv_dir, srv_name, files)
        result.carried_files += len(files)

    for issue in validate_inventory_policies(inventory):
        result.warnings.append(f"[{issue.code}] {issue.message}")

    return result
