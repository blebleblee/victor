"""Bootstrap and merge YAML inventory from a pulled BIND9 + ISC DHCP snapshot."""

from __future__ import annotations

import contextlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from victor.allocator import find_room_for_ip
from victor.audit import resolve_snapshot_id
from victor.config import VictorConfig, is_secret_key_path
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
    inventory_dir_path,
    inventory_exists,
    load_inventory,
    save_inventory,
    validate_inventory_policies,
)
from victor.parsers.bind import (
    BindZoneConfig,
    BindZoneFile,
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
    )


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

    imported_hosts: list[HostEntry] = []
    hosts_by_ip: dict[ipaddress.IPv4Address, HostEntry] = {}
    hosts_by_key: dict[tuple[str, ZoneKind], HostEntry] = {}
    seen_macs: set[str] = set()

    # 1. Import DHCP static reservations.
    for res in dhcp_cfg.hosts:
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
        clean_raw = raw_name.lower().rstrip(".")
        zone_choice: ZoneKind = "main"
        domain_for_zone = main_domain
        for z_key, domain in reversed(zone_pairs):
            if clean_raw.endswith(f".{domain.lower()}") or (
                z_key != "main" and addr in zone_ip_sets[z_key] and addr not in zone_ip_sets["main"]
            ):
                zone_choice = z_key
                domain_for_zone = domain
                break
        if zone_choice == "main":
            for ez_domain, ez_nets in extra_zone_subnets.items():
                if any(addr in n for n in ez_nets):
                    zone_choice = ez_domain
                    domain_for_zone = ez_domain
                    break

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

        entry = HostEntry(
            hostname=label,
            zone=zone_choice,
            ip=addr,
            mac=res.mac,
            mode="reserved",
            status="active",
            source="import",
        )
        imported_hosts.append(entry)
        hosts_by_ip[addr] = entry
        hosts_by_key[(label, zone_choice)] = entry
        seen_macs.add(res.mac)
        result.reserved_hosts += 1

    # 2. Import static DNS A records (excluding DDNS DHCID dynamic leases) + preserve extra records.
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
                    if existing_host.zone == z_key:
                        if (
                            existing_host.hostname != simple_label
                            and simple_label not in existing_host.aliases
                        ):
                            existing_host.aliases.append(simple_label)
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

    # 3. Preserve non-host records from any reverse PTR zones in the snapshot.
    if named_cfg is not None:
        host_ip_strs = {str(ip) for ip in hosts_by_ip}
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
                    # Check if PTR FQDN corresponds to an already-imported IPv4 host.
                    parts = rec.fqdn.removesuffix(".in-addr.arpa").split(".")
                    if len(parts) == 4 and ".".join(reversed(parts)) in host_ip_strs:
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
        for candidate in imported_hosts:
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

    for issue in validate_inventory_policies(inventory):
        result.warnings.append(f"[{issue.code}] {issue.message}")

    return result
