"""Service wiring, syntax, and failover parity auditor for Victor."""

from __future__ import annotations

import ipaddress
import json
import shlex
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from victor.config import ServerConfig, VictorConfig
from victor.inventory import (
    inventory_dir_path,
    inventory_exists,
    load_inventory,
    validate_inventory_policies,
)
from victor.parsers.bind import (
    NamedConfig,
    make_snapshot_file_loader,
    parse_named_conf,
    parse_zone_file,
    resolve_bind_zone_path,
)
from victor.parsers.dhcpd import (
    DhcpConfig,
    DhcpHostReservation,
    parse_dhcpd_conf,
)
from victor.pull import SKIP_FILENAMES, SKIP_SUFFIXES
from victor.transport import ParamikoTransport, RemoteTransport

TransportFactory = Callable[[ServerConfig], RemoteTransport]
Severity = Literal["pass", "info", "warn", "fail"]
Category = Literal["bind", "dhcp", "adguard", "runtime", "snapshot", "inventory"]


class AuditFinding(BaseModel):
    """Single check outcome produced by `victor audit`."""

    check_id: str
    category: Category
    severity: Severity
    server: str
    title: str
    detail: str
    remediation: str | None = None


class AuditReport(BaseModel):
    """Structured report aggregating all findings for an audit run."""

    snapshot_id: str
    live_checks_run: bool = False
    findings: list[AuditFinding] = Field(default_factory=list)

    @property
    def counts(self) -> dict[Severity, int]:
        """Return counts grouped by severity."""
        totals: dict[Severity, int] = {"pass": 0, "info": 0, "warn": 0, "fail": 0}
        for finding in self.findings:
            totals[finding.severity] += 1
        return totals

    def has_failures(self, *, strict: bool = False) -> bool:
        """Return True if any failing (or warning under --strict) findings exist."""
        counts = self.counts
        if counts["fail"] > 0:
            return True
        return strict and counts["warn"] > 0


def resolve_snapshot_id(base_dir: Path, config: VictorConfig, snapshot_id: str | None) -> str:
    """Resolve an explicit snapshot ID or read `snapshots/LATEST`."""
    snapshots_base = base_dir / config.workspace.snapshots_dir
    if snapshot_id is not None:
        target = snapshots_base / snapshot_id
        if not target.is_dir():
            raise FileNotFoundError(f"Snapshot '{snapshot_id}' not found under {snapshots_base}")
        return snapshot_id

    latest_file = snapshots_base / "LATEST"
    if not latest_file.is_file():
        raise FileNotFoundError(f"No snapshots found at {snapshots_base}. Run 'victor pull' first.")
    resolved = latest_file.read_text(encoding="utf-8").strip()
    if not resolved or not (snapshots_base / resolved).is_dir():
        raise FileNotFoundError(
            f"LATEST points to missing snapshot '{resolved}' under {snapshots_base}."
        )
    return resolved


def _is_expected_skipped_include(path: str) -> bool:
    name = path.rsplit("/", maxsplit=1)[-1]
    return name in SKIP_FILENAMES or path.endswith(SKIP_SUFFIXES)


def _parse_sysconfig_env(content: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", maxsplit=1)
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        values[key.strip()] = val
    return values


def _ip_in_range(ip: ipaddress.IPv4Address, start_s: str, end_s: str) -> bool:
    try:
        start = ipaddress.IPv4Address(start_s)
        end = ipaddress.IPv4Address(end_s)
    except ipaddress.AddressValueError:
        return False
    return int(start) <= int(ip) <= int(end)


def _expected_zones(config: VictorConfig) -> list[str]:
    zones: list[str] = []
    for z in (*config.network.all_forward_zones(), *config.network.ddns_zones):
        clean = z.strip().rstrip(".")
        if clean and clean not in zones:
            zones.append(clean)
    return zones


def _expected_reverse_zones(config: VictorConfig) -> list[str]:
    origins: list[str] = []
    for cidr in config.network.all_managed_cidrs():
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            continue
        blocks = list(net.subnets(new_prefix=24)) if net.prefixlen < 24 else [net]
        for block in blocks:
            octets = str(block.network_address).split(".")
            origin = f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa"
            if origin not in origins:
                origins.append(origin)
    return origins


def _audit_bind_server(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    config: VictorConfig,
    named_cfg: NamedConfig,
    file_loader: Callable[[str], str | None],
    has_secondary: bool,
    findings: list[AuditFinding],
) -> None:
    unexpected_missing = [
        inc for inc in named_cfg.missing_includes if not _is_expected_skipped_include(inc)
    ]
    if unexpected_missing:
        findings.append(
            AuditFinding(
                check_id="bind.includes",
                category="bind",
                severity="warn",
                server=server_name,
                title="Missing BIND9 include file(s) in snapshot",
                detail=", ".join(unexpected_missing),
                remediation="Ensure referenced include files exist on the server and re-run pull.",
            )
        )

    # AdGuard upstream forwarder check
    expected_addr = server_cfg.adguard_host
    expected_port = server_cfg.adguard_port
    has_adguard = any(
        fwd.address == expected_addr and fwd.port == expected_port for fwd in named_cfg.forwarders
    )
    if not named_cfg.forwarders:
        findings.append(
            AuditFinding(
                check_id="adguard.forwarders",
                category="adguard",
                severity="fail",
                server=server_name,
                title="No BIND9 forwarders configured",
                detail=f"Expected upstream AdGuard forwarder {expected_addr} port {expected_port}.",
                remediation=(
                    f"Configure `forwarders {{ {expected_addr} port {expected_port}; }};` "
                    "and `forward only;` in named.conf options."
                ),
            )
        )
    elif has_adguard:
        mode_note = f" (forward {named_cfg.forward_mode})" if named_cfg.forward_mode else ""
        findings.append(
            AuditFinding(
                check_id="adguard.forwarders",
                category="adguard",
                severity="pass",
                server=server_name,
                title="AdGuard upstream forwarder wired",
                detail=f"Forwarding to {expected_addr}:{expected_port}{mode_note}.",
            )
        )
        if named_cfg.forward_mode != "only":
            findings.append(
                AuditFinding(
                    check_id="adguard.forward_mode",
                    category="adguard",
                    severity="warn",
                    server=server_name,
                    title="BIND9 forward mode is not `only`",
                    detail=(
                        f"Current mode is '{named_cfg.forward_mode or 'unset'}'; "
                        "BIND may bypass AdGuard via root hints if AdGuard stalls."
                    ),
                    remediation="Set `forward only;` inside BIND9 `options { ... };`.",
                )
            )
    else:
        configured = ", ".join(f"{f.address}:{f.port}" for f in named_cfg.forwarders)
        findings.append(
            AuditFinding(
                check_id="adguard.forwarders",
                category="adguard",
                severity="fail",
                server=server_name,
                title="AdGuard forwarder mismatch",
                detail=(
                    f"Configured forwarders [{configured}] do not match "
                    f"{expected_addr}:{expected_port}."
                ),
                remediation=(
                    "Update named.conf forwarders or victor.yaml adguard_host/adguard_port."
                ),
            )
        )

    expected_type = "master" if server_cfg.role == "primary" else "slave"
    allowed_nets = [
        ipaddress.ip_network(cidr, strict=False) for cidr in config.network.all_managed_cidrs()
    ]

    for rev_zone in _expected_reverse_zones(config):
        rz = named_cfg.zones.get(rev_zone)
        if rz is None:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{rev_zone}",
                    category="bind",
                    severity="info",
                    server=server_name,
                    title=f"Reverse zone '{rev_zone}' not declared in named.conf",
                    detail="Victor generates /24 reverse PTR zones during `victor build`.",
                )
            )
            continue
        if rz.zone_type != expected_type:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{rev_zone}.type",
                    category="bind",
                    severity="fail",
                    server=server_name,
                    title=f"Unexpected type for reverse zone '{rev_zone}'",
                    detail=f"Found type '{rz.zone_type}', expected '{expected_type}'.",
                )
            )
        else:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{rev_zone}",
                    category="bind",
                    severity="pass",
                    server=server_name,
                    title=f"Reverse zone '{rev_zone}' declared as {expected_type}",
                    detail=f"File: {rz.file or '(inline/none)'}",
                )
            )

    for zone_name in _expected_zones(config):
        zone = named_cfg.zones.get(zone_name)
        if zone is None:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{zone_name}",
                    category="bind",
                    severity="fail",
                    server=server_name,
                    title=f"Missing zone '{zone_name}' in named.conf",
                    detail=f"Expected a '{expected_type}' zone declaration for '{zone_name}'.",
                    remediation=f'Add `zone "{zone_name}" {{ type {expected_type}; ... }};`.',
                )
            )
            continue

        if zone.zone_type != expected_type:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{zone_name}.type",
                    category="bind",
                    severity="fail",
                    server=server_name,
                    title=f"Unexpected type for zone '{zone_name}'",
                    detail=f"Found type '{zone.zone_type}', expected '{expected_type}'.",
                )
            )
            continue

        findings.append(
            AuditFinding(
                check_id=f"bind.zone.{zone_name}",
                category="bind",
                severity="pass",
                server=server_name,
                title=f"Zone '{zone_name}' declared as {expected_type}",
                detail=f"File: {zone.file or '(inline/none)'}",
            )
        )

        if server_cfg.role == "primary":
            effective_transfer = zone.allow_transfer or named_cfg.allow_transfer
            effective_notify = zone.also_notify or named_cfg.also_notify
            if "any" in effective_transfer:
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zone.{zone_name}.transfer_acl",
                        category="bind",
                        severity="warn",
                        server=server_name,
                        title=f"Open zone transfer ACL on '{zone_name}'",
                        detail="`allow-transfer` permits `any`.",
                        remediation="Restrict `allow-transfer` to secondary server IP or TSIG key.",
                    )
                )
            elif has_secondary and not effective_transfer:
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zone.{zone_name}.transfer_acl",
                        category="bind",
                        severity="warn",
                        server=server_name,
                        title=f"No explicit allow-transfer on '{zone_name}'",
                        detail=(
                            "A secondary server is configured, but no allow-transfer ACL was found."
                        ),
                        remediation="Add secondary server IP or TSIG key to `allow-transfer`.",
                    )
                )
            if has_secondary and not effective_notify:
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zone.{zone_name}.notify",
                        category="bind",
                        severity="info",
                        server=server_name,
                        title=f"No explicit also-notify on '{zone_name}'",
                        detail="Consider adding `also-notify` pointing to the secondary server.",
                    )
                )

            if zone_name in config.network.ddns_zones and not (
                zone.allow_update or zone.update_policy
            ):
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zone.{zone_name}.ddns",
                        category="bind",
                        severity="warn",
                        server=server_name,
                        title=f"DDNS zone '{zone_name}' lacks allow-update/update-policy",
                        detail=(
                            "Zone is listed in network.ddns_zones, "
                            "but named.conf has no update ACL."
                        ),
                        remediation="Configure `allow-update { key ...; };` or `update-policy`.",
                    )
                )

            if zone.dnssec_policy:
                if (
                    zone.dnssec_policy not in ("default", "insecure")
                    and zone.dnssec_policy not in named_cfg.dnssec_policies
                ):
                    findings.append(
                        AuditFinding(
                            check_id=f"bind.zone.{zone_name}.dnssec_policy",
                            category="bind",
                            severity="fail",
                            server=server_name,
                            title=(
                                f"Undefined dnssec-policy '{zone.dnssec_policy}' on '{zone_name}'"
                            ),
                            detail="Policy referenced on zone was not found in named.conf.",
                        )
                    )
                else:
                    findings.append(
                        AuditFinding(
                            check_id=f"bind.zone.{zone_name}.dnssec_policy",
                            category="bind",
                            severity="pass",
                            server=server_name,
                            title=(
                                f"DNSSEC policy '{zone.dnssec_policy}' configured on '{zone_name}'"
                            ),
                            detail=(
                                f"inline-signing={'yes' if zone.inline_signing else 'no'}, "
                                f"key-directory={zone.key_directory or named_cfg.directory}"
                            ),
                        )
                    )
                if zone_name in config.network.ddns_zones and not zone.inline_signing:
                    findings.append(
                        AuditFinding(
                            check_id=f"bind.zone.{zone_name}.inline_signing",
                            category="bind",
                            severity="warn",
                            server=server_name,
                            title=f"DNSSEC + DDNS zone '{zone_name}' lacks inline-signing yes",
                            detail=(
                                "BIND9 requires `inline-signing yes;` for dnssec-policy "
                                "alongside dynamic DDNS updates."
                            ),
                        )
                    )

            if not zone.file:
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zonefile.{zone_name}",
                        category="bind",
                        severity="fail",
                        server=server_name,
                        title=f"Master zone '{zone_name}' has no `file` directive",
                        detail="Primary zones require a `file` path in named.conf.",
                    )
                )
            else:
                resolved_path = resolve_bind_zone_path(zone.file, named_cfg.directory)
                zone_text = file_loader(resolved_path)
                if zone_text is None:
                    findings.append(
                        AuditFinding(
                            check_id=f"bind.zonefile.{zone_name}",
                            category="bind",
                            severity="fail",
                            server=server_name,
                            title=f"Zone file missing from snapshot for '{zone_name}'",
                            detail=f"Expected pulled file at {resolved_path}.",
                        )
                    )
                else:
                    parsed_zone = parse_zone_file(zone_text, origin=zone_name)
                    if parsed_zone.soa is None:
                        findings.append(
                            AuditFinding(
                                check_id=f"bind.zonefile.{zone_name}.soa",
                                category="bind",
                                severity="fail",
                                server=server_name,
                                title=f"Missing SOA record in '{zone_name}' zone file",
                                detail=f"Parsed {len(parsed_zone.records)} records without an SOA.",
                            )
                        )
                    else:
                        ns_count = sum(1 for r in parsed_zone.records if r.rtype == "NS")
                        if ns_count == 0:
                            findings.append(
                                AuditFinding(
                                    check_id=f"bind.zonefile.{zone_name}.ns",
                                    category="bind",
                                    severity="warn",
                                    server=server_name,
                                    title=f"No NS record found in '{zone_name}' zone file",
                                    detail="RFC 1035 zones should contain at least one NS record.",
                                )
                            )
                        findings.append(
                            AuditFinding(
                                check_id=f"bind.zonefile.{zone_name}",
                                category="bind",
                                severity="pass",
                                server=server_name,
                                title=f"Zone file '{zone_name}' parsed cleanly",
                                detail=(
                                    f"SOA serial {parsed_zone.soa.serial}, "
                                    f"{len(parsed_zone.records)} records, {ns_count} NS."
                                ),
                            )
                        )

                    # Check for conflicting A records, legacy inline DNSKEYs, and out-of-subnet IPs.
                    if zone.dnssec_policy and any(r.rtype == "DNSKEY" for r in parsed_zone.records):
                        findings.append(
                            AuditFinding(
                                check_id=f"bind.zonefile.{zone_name}.legacy_dnskey",
                                category="bind",
                                severity="info",
                                server=server_name,
                                title=f"Raw zone '{zone_name}' contains inline DNSKEY record(s)",
                                detail=(
                                    "Zone uses `dnssec-policy`; verify whether hardcoded DNSKEY "
                                    "records are retired legacy artifacts."
                                ),
                            )
                        )
                    a_by_fqdn: dict[str, set[str]] = defaultdict(set)
                    for rec in parsed_zone.records:
                        if rec.rtype == "A":
                            a_by_fqdn[rec.fqdn].add(rec.rdata.strip())
                            if allowed_nets:
                                try:
                                    addr = ipaddress.ip_address(rec.rdata.strip())
                                    if not any(addr in net for net in allowed_nets):
                                        findings.append(
                                            AuditFinding(
                                                check_id=f"bind.zonefile.{zone_name}.subnet",
                                                category="bind",
                                                severity="info",
                                                server=server_name,
                                                title=(
                                                    f"A record outside {config.network.subnet_cidr}"
                                                ),
                                                detail=f"{rec.fqdn} -> {rec.rdata}",
                                            )
                                        )
                                except ValueError:
                                    findings.append(
                                        AuditFinding(
                                            check_id=f"bind.zonefile.{zone_name}.a_syntax",
                                            category="bind",
                                            severity="fail",
                                            server=server_name,
                                            title=f"Invalid IPv4 A record in '{zone_name}'",
                                            detail=f"{rec.fqdn} -> '{rec.rdata}'",
                                        )
                                    )
                    for fqdn, ips in sorted(a_by_fqdn.items()):
                        if len(ips) > 1:
                            findings.append(
                                AuditFinding(
                                    check_id=f"bind.zonefile.{zone_name}.multi_a",
                                    category="bind",
                                    severity="info",
                                    server=server_name,
                                    title=f"Multiple A records for {fqdn}",
                                    detail=", ".join(sorted(ips)),
                                )
                            )
        else:
            if not zone.masters:
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zone.{zone_name}.masters",
                        category="bind",
                        severity="fail",
                        server=server_name,
                        title=f"Secondary zone '{zone_name}' has no masters",
                        detail="Slave zones require `masters { <primary-ip>; };` for AXFR.",
                    )
                )


def _audit_dhcp_server(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    config: VictorConfig,
    dhcp_cfg: DhcpConfig,
    sysconfig_content: str | None,
    findings: list[AuditFinding],
) -> None:
    unexpected_missing = [
        inc for inc in dhcp_cfg.missing_includes if not _is_expected_skipped_include(inc)
    ]
    if unexpected_missing:
        findings.append(
            AuditFinding(
                check_id="dhcp.includes",
                category="dhcp",
                severity="warn",
                server=server_name,
                title="Missing dhcpd.conf include file(s) in snapshot",
                detail=", ".join(unexpected_missing),
            )
        )

    matching_subnets = [s for s in dhcp_cfg.subnets if s.cidr == config.network.subnet_cidr]
    if matching_subnets:
        findings.append(
            AuditFinding(
                check_id="dhcp.subnet",
                category="dhcp",
                severity="pass",
                server=server_name,
                title=f"DHCP subnet matches {config.network.subnet_cidr}",
                detail=f"Found {len(matching_subnets[0].pools)} pool(s) in subnet.",
            )
        )
    else:
        found_cidrs = ", ".join(s.cidr for s in dhcp_cfg.subnets) or "none"
        findings.append(
            AuditFinding(
                check_id="dhcp.subnet",
                category="dhcp",
                severity="fail",
                server=server_name,
                title="DHCP subnet mismatch",
                detail=(
                    f"Expected subnet {config.network.subnet_cidr}; "
                    f"found [{found_cidrs}] in dhcpd.conf."
                ),
            )
        )

    if config.network.ddns_zones:
        if dhcp_cfg.ddns_update_style in ("interim", "standard"):
            findings.append(
                AuditFinding(
                    check_id="dhcp.ddns",
                    category="dhcp",
                    severity="pass",
                    server=server_name,
                    title="DHCP DDNS update style enabled",
                    detail=f"ddns-update-style {dhcp_cfg.ddns_update_style}",
                )
            )
        else:
            findings.append(
                AuditFinding(
                    check_id="dhcp.ddns",
                    category="dhcp",
                    severity="warn",
                    server=server_name,
                    title="DHCP DDNS updates not configured",
                    detail=(
                        f"network.ddns_zones is set, but ddns-update-style is "
                        f"'{dhcp_cfg.ddns_update_style or 'unset'}'."
                    ),
                    remediation="Set `ddns-update-style interim;` or `standard;` in dhcpd.conf.",
                )
            )

    if sysconfig_content is not None:
        env = _parse_sysconfig_env(sysconfig_content)
        iface = env.get("DHCPD_INTERFACE", "").strip()
        if not iface:
            findings.append(
                AuditFinding(
                    check_id="dhcp.sysconfig.interface",
                    category="dhcp",
                    severity="warn",
                    server=server_name,
                    title="DHCPD_INTERFACE is empty in /etc/sysconfig/dhcpd",
                    detail="SLES 15 dhcpd requires DHCPD_INTERFACE to bind to the LAN NIC.",
                    remediation='Set `DHCPD_INTERFACE="<nic>"` in /etc/sysconfig/dhcpd.',
                )
            )
        else:
            findings.append(
                AuditFinding(
                    check_id="dhcp.sysconfig.interface",
                    category="dhcp",
                    severity="pass",
                    server=server_name,
                    title="SLES DHCPD_INTERFACE configured",
                    detail=f"DHCPD_INTERFACE={iface}",
                )
            )

    # Reservation hygiene: duplicate MACs, duplicate IPs, pool overlaps, subnet membership.
    by_mac: dict[str, list[str]] = defaultdict(list)
    by_ip: dict[str, list[str]] = defaultdict(list)
    all_ranges: list[tuple[str, str]] = [
        rng for sub in dhcp_cfg.subnets for pool in sub.pools for rng in pool.ranges
    ]
    target_net = ipaddress.IPv4Network(config.network.subnet_cidr, strict=False)

    for host in dhcp_cfg.hosts:
        if host.mac:
            by_mac[host.mac].append(host.name)
        for addr_s in host.fixed_addresses:
            by_ip[addr_s].append(host.name)
            try:
                addr = ipaddress.IPv4Address(addr_s)
            except ipaddress.AddressValueError:
                continue
            if addr not in target_net:
                findings.append(
                    AuditFinding(
                        check_id=f"dhcp.reservation.{host.name}.subnet",
                        category="dhcp",
                        severity="warn",
                        server=server_name,
                        title=(
                            f"Static reservation '{host.name}' outside {config.network.subnet_cidr}"
                        ),
                        detail=f"fixed-address {addr_s}",
                    )
                )
            for start_s, end_s in all_ranges:
                if _ip_in_range(addr, start_s, end_s):
                    findings.append(
                        AuditFinding(
                            check_id=f"dhcp.reservation.{host.name}.pool_overlap",
                            category="dhcp",
                            severity="fail",
                            server=server_name,
                            title=f"Reservation '{host.name}' overlaps dynamic DHCP pool",
                            detail=f"{addr_s} lies inside dynamic range {start_s}-{end_s}.",
                            remediation=(
                                "Move reservation outside pool range or shrink dynamic pool."
                            ),
                        )
                    )

    for mac, names in sorted(by_mac.items()):
        if len(names) > 1:
            findings.append(
                AuditFinding(
                    check_id="dhcp.reservations.duplicate_mac",
                    category="dhcp",
                    severity="fail",
                    server=server_name,
                    title=f"Duplicate MAC address {mac} in dhcpd.conf",
                    detail=f"Shared by host blocks: {', '.join(names)}",
                )
            )

    for ip_s, names in sorted(by_ip.items()):
        if len(names) > 1:
            findings.append(
                AuditFinding(
                    check_id="dhcp.reservations.duplicate_ip",
                    category="dhcp",
                    severity="fail",
                    server=server_name,
                    title=f"Duplicate fixed-address {ip_s} in dhcpd.conf",
                    detail=f"Shared by host blocks: {', '.join(names)}",
                )
            )

    if not dhcp_cfg.hosts:
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.count",
                category="dhcp",
                severity="info",
                server=server_name,
                title="No static DHCP host reservations found",
                detail="dhcpd.conf contains 0 host declarations.",
            )
        )
    else:
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.count",
                category="dhcp",
                severity="pass",
                server=server_name,
                title=f"Parsed {len(dhcp_cfg.hosts)} static DHCP reservation(s)",
                detail=f"On {server_name} ({server_cfg.role}).",
            )
        )


def _audit_cluster_dhcp_parity(
    *,
    primary_name: str,
    primary_dhcp: DhcpConfig,
    secondary_name: str,
    secondary_dhcp: DhcpConfig,
    findings: list[AuditFinding],
) -> None:
    p_peers = primary_dhcp.failover_peers
    s_peers = secondary_dhcp.failover_peers

    if not p_peers or not s_peers:
        findings.append(
            AuditFinding(
                check_id="dhcp.failover.configured",
                category="dhcp",
                severity="fail",
                server="cluster",
                title="DHCP failover not configured on both servers",
                detail=(
                    f"{primary_name} peers: {list(p_peers) or 'none'}; "
                    f"{secondary_name} peers: {list(s_peers) or 'none'}."
                ),
                remediation="Configure matching `failover peer` blocks on primary and secondary.",
            )
        )
    else:
        shared_names = sorted(set(p_peers) & set(s_peers))
        only_p = sorted(set(p_peers) - set(s_peers))
        only_s = sorted(set(s_peers) - set(p_peers))
        if only_p or only_s:
            findings.append(
                AuditFinding(
                    check_id="dhcp.failover.peer_names",
                    category="dhcp",
                    severity="fail",
                    server="cluster",
                    title="DHCP failover peer name mismatch",
                    detail=f"Only on {primary_name}: {only_p}; only on {secondary_name}: {only_s}.",
                )
            )

        for peer_name in shared_names:
            pp = p_peers[peer_name]
            sp = s_peers[peer_name]
            issues: list[str] = []
            if pp.role != "primary":
                issues.append(f"{primary_name} role is '{pp.role}' (expected 'primary')")
            if sp.role != "secondary":
                issues.append(f"{secondary_name} role is '{sp.role}' (expected 'secondary')")
            if pp.mclt is None:
                issues.append(f"{primary_name} missing `mclt`")
            if pp.split is None and pp.hba is None:
                issues.append(f"{primary_name} missing `split` or `hba`")
            if sp.mclt is not None or sp.split is not None or sp.hba is not None:
                issues.append(
                    f"{secondary_name} must not define mclt/split/hba in secondary failover block"
                )
            if pp.address != sp.peer_address or sp.address != pp.peer_address:
                issues.append(
                    f"address/peer-address mismatch "
                    f"({pp.address} <-> {sp.peer_address}, {sp.address} <-> {pp.peer_address})"
                )
            if pp.port != sp.peer_port or sp.port != pp.peer_port:
                issues.append(
                    f"port/peer-port mismatch "
                    f"({pp.port} <-> {sp.peer_port}, {sp.port} <-> {pp.peer_port})"
                )
            for field_name in (
                "max_response_delay",
                "max_unacked_updates",
                "load_balance_max_seconds",
            ):
                pv = getattr(pp, field_name)
                sv = getattr(sp, field_name)
                if pv != sv:
                    issues.append(f"{field_name} differs ({pv} vs {sv})")

            if issues:
                findings.append(
                    AuditFinding(
                        check_id=f"dhcp.failover.peer.{peer_name}",
                        category="dhcp",
                        severity="fail",
                        server="cluster",
                        title=f"Failover peer '{peer_name}' parity errors",
                        detail="; ".join(issues),
                    )
                )
            else:
                findings.append(
                    AuditFinding(
                        check_id=f"dhcp.failover.peer.{peer_name}",
                        category="dhcp",
                        severity="pass",
                        server="cluster",
                        title=f"Failover peer '{peer_name}' wired cleanly",
                        detail=f"{pp.address}:{pp.port} <-> {sp.address}:{sp.port}",
                    )
                )

    # Dynamic pool range parity
    p_ranges = sorted(
        (sub.cidr, pool.failover_peer or "", rng[0], rng[1])
        for sub in primary_dhcp.subnets
        for pool in sub.pools
        for rng in pool.ranges
    )
    s_ranges = sorted(
        (sub.cidr, pool.failover_peer or "", rng[0], rng[1])
        for sub in secondary_dhcp.subnets
        for pool in sub.pools
        for rng in pool.ranges
    )
    if p_ranges != s_ranges:
        findings.append(
            AuditFinding(
                check_id="dhcp.failover.pools",
                category="dhcp",
                severity="fail",
                server="cluster",
                title="Dynamic DHCP pool ranges/peers differ between primary and secondary",
                detail=f"{primary_name}: {p_ranges}; {secondary_name}: {s_ranges}",
            )
        )
    elif p_ranges:
        findings.append(
            AuditFinding(
                check_id="dhcp.failover.pools",
                category="dhcp",
                severity="pass",
                server="cluster",
                title="Dynamic DHCP pool ranges match across failover peers",
                detail=", ".join(f"{r[2]}-{r[3]} ({r[1] or 'no-peer'})" for r in p_ranges),
            )
        )

    # Static host reservation parity
    def _index_hosts(hosts: list[DhcpHostReservation]) -> dict[str, DhcpHostReservation]:
        indexed: dict[str, DhcpHostReservation] = {}
        for h in hosts:
            key = h.mac if h.mac else f"name:{h.name}"
            indexed[key] = h
        return indexed

    p_idx = _index_hosts(primary_dhcp.hosts)
    s_idx = _index_hosts(secondary_dhcp.hosts)

    missing_on_sec = sorted(set(p_idx) - set(s_idx))
    missing_on_pri = sorted(set(s_idx) - set(p_idx))
    mismatched: list[str] = []

    for key in sorted(set(p_idx) & set(s_idx)):
        ph = p_idx[key]
        sh = s_idx[key]
        if ph.fixed_addresses != sh.fixed_addresses or ph.name != sh.name:
            mismatched.append(
                f"{key}: {primary_name}=({ph.name}, {ph.fixed_addresses}) vs "
                f"{secondary_name}=({sh.name}, {sh.fixed_addresses})"
            )

    if missing_on_sec:
        names = [f"{p_idx[k].name} ({k})" for k in missing_on_sec]
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.parity.missing_secondary",
                category="dhcp",
                severity="fail",
                server="cluster",
                title=f"{len(missing_on_sec)} reservation(s) missing on {secondary_name}",
                detail=", ".join(names),
                remediation="Sync static reservations across primary and secondary dhcpd.conf.",
            )
        )
    if missing_on_pri:
        names = [f"{s_idx[k].name} ({k})" for k in missing_on_pri]
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.parity.missing_primary",
                category="dhcp",
                severity="fail",
                server="cluster",
                title=f"{len(missing_on_pri)} reservation(s) missing on {primary_name}",
                detail=", ".join(names),
                remediation="Sync static reservations across primary and secondary dhcpd.conf.",
            )
        )
    if mismatched:
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.parity.mismatch",
                category="dhcp",
                severity="fail",
                server="cluster",
                title="Reservation IP/name mismatch between primary and secondary",
                detail="; ".join(mismatched),
            )
        )
    if not missing_on_sec and not missing_on_pri and not mismatched:
        findings.append(
            AuditFinding(
                check_id="dhcp.reservations.parity",
                category="dhcp",
                severity="pass",
                server="cluster",
                title="Primary & secondary static DHCP reservations are in sync",
                detail=f"Verified {len(p_idx)} reservation(s) match identically.",
            )
        )


def _audit_snapshot_diagnostics(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    diag_dir: Path,
    findings: list[AuditFinding],
) -> None:
    services_path = diag_dir / "services.txt"
    if services_path.is_file():
        lines = [ln.strip() for ln in services_path.read_text(encoding="utf-8").splitlines() if ln]
        bad = [ln for ln in lines if ln != "active"]
        if bad:
            findings.append(
                AuditFinding(
                    check_id="runtime.services",
                    category="runtime",
                    severity="warn",
                    server=server_name,
                    title="Inactive/failed service observed during pull",
                    detail=f"systemctl is-active output: {', '.join(lines)}",
                )
            )
        elif lines:
            findings.append(
                AuditFinding(
                    check_id="runtime.services",
                    category="runtime",
                    severity="pass",
                    server=server_name,
                    title="DNS & DHCP services active at snapshot time",
                    detail=f"Status: {', '.join(lines)}",
                )
            )

    sockets_path = diag_dir / "sockets.txt"
    if sockets_path.is_file():
        sockets_text = sockets_path.read_text(encoding="utf-8")
        port_token = f":{server_cfg.adguard_port}"
        if port_token in sockets_text:
            findings.append(
                AuditFinding(
                    check_id="runtime.adguard_socket",
                    category="adguard",
                    severity="pass",
                    server=server_name,
                    title=f"AdGuard socket listening on port {server_cfg.adguard_port}",
                    detail=f"Detected {port_token} in pulled ss -tulnp diagnostics.",
                )
            )
        else:
            findings.append(
                AuditFinding(
                    check_id="runtime.adguard_socket",
                    category="adguard",
                    severity="warn",
                    server=server_name,
                    title=f"AdGuard port {server_cfg.adguard_port} not seen in sockets.txt",
                    detail="AdGuard container may be down or ss lacked permissions.",
                )
            )


def _run_live_checks(
    *,
    config: VictorConfig,
    named_configs: dict[str, NamedConfig],
    transport_factory: TransportFactory,
    findings: list[AuditFinding],
) -> None:
    transports: dict[str, RemoteTransport] = {}
    soa_serials: dict[str, dict[str, str]] = defaultdict(dict)

    try:
        for server_name, server_cfg in config.servers.items():
            transport = transport_factory(server_cfg)
            transports[server_name] = transport

            # 1. named-checkconf
            nc_cmd = f"named-checkconf {shlex.quote(server_cfg.paths.named_conf)}"
            nc_res = transport.run(nc_cmd, sudo=True)
            if nc_res.returncode == 0:
                findings.append(
                    AuditFinding(
                        check_id="live.bind.checkconf",
                        category="bind",
                        severity="pass",
                        server=server_name,
                        title="Live named-checkconf passed",
                        detail=server_cfg.paths.named_conf,
                    )
                )
            else:
                detail = (nc_res.stderr or nc_res.stdout).strip() or f"exit {nc_res.returncode}"
                findings.append(
                    AuditFinding(
                        check_id="live.bind.checkconf",
                        category="bind",
                        severity="fail",
                        server=server_name,
                        title="Live named-checkconf failed",
                        detail=detail,
                    )
                )

            # 2. named-checkzone for primary master zones (forward + declared reverse)
            named_cfg = named_configs.get(server_name)
            if server_cfg.role == "primary" and named_cfg is not None:
                checkzone_targets = list(_expected_zones(config))
                for rz in _expected_reverse_zones(config):
                    if rz in named_cfg.zones and rz not in checkzone_targets:
                        checkzone_targets.append(rz)
                for zone_name in checkzone_targets:
                    z = named_cfg.zones.get(zone_name)
                    if z and z.zone_type == "master" and z.file:
                        zone_path = resolve_bind_zone_path(z.file, named_cfg.directory)
                        cz_cmd = (
                            f"named-checkzone {shlex.quote(zone_name)} {shlex.quote(zone_path)}"
                        )
                        cz_res = transport.run(cz_cmd, sudo=True)
                        if cz_res.returncode == 0:
                            findings.append(
                                AuditFinding(
                                    check_id=f"live.bind.checkzone.{zone_name}",
                                    category="bind",
                                    severity="pass",
                                    server=server_name,
                                    title=f"Live named-checkzone '{zone_name}' passed",
                                    detail=cz_res.stdout.strip().splitlines()[-1]
                                    if cz_res.stdout.strip()
                                    else "OK",
                                )
                            )
                        else:
                            detail = (
                                cz_res.stderr or cz_res.stdout
                            ).strip() or f"exit {cz_res.returncode}"
                            findings.append(
                                AuditFinding(
                                    check_id=f"live.bind.checkzone.{zone_name}",
                                    category="bind",
                                    severity="fail",
                                    server=server_name,
                                    title=f"Live named-checkzone '{zone_name}' failed",
                                    detail=detail,
                                )
                            )
                        if z.dnssec_policy and z.dnssec_policy != "insecure":
                            key_dir = z.key_directory or named_cfg.directory
                            k_pattern = (
                                f"{shlex.quote(key_dir)}/K{shlex.quote(zone_name)}.+*.private"
                            )
                            k_res = transport.run(f"ls -1 {k_pattern}", sudo=True)
                            if k_res.returncode == 0 and k_res.stdout.strip():
                                key_count = len(k_res.stdout.strip().splitlines())
                                findings.append(
                                    AuditFinding(
                                        check_id=f"live.bind.dnssec_keys.{zone_name}",
                                        category="bind",
                                        severity="pass",
                                        server=server_name,
                                        title=(
                                            f"Live DNSSEC private key(s) present for '{zone_name}'"
                                        ),
                                        detail=f"Found {key_count} private key(s) in {key_dir}.",
                                    )
                                )
                            else:
                                findings.append(
                                    AuditFinding(
                                        check_id=f"live.bind.dnssec_keys.{zone_name}",
                                        category="bind",
                                        severity="fail",
                                        server=server_name,
                                        title=f"Missing DNSSEC private key(s) for '{zone_name}'",
                                        detail=f"Expected K{zone_name}.+*.private in {key_dir}.",
                                    )
                                )
                            dk_res = transport.run(
                                f"dig @127.0.0.1 {shlex.quote(zone_name)} DNSKEY "
                                "+short +time=2 +tries=1"
                            )
                            if dk_res.returncode == 0 and dk_res.stdout.strip():
                                findings.append(
                                    AuditFinding(
                                        check_id=f"live.bind.dnskey.{zone_name}",
                                        category="bind",
                                        severity="pass",
                                        server=server_name,
                                        title=f"Live DNSKEY served for '{zone_name}'",
                                        detail="Authoritative DNSKEY response received.",
                                    )
                                )
                            else:
                                findings.append(
                                    AuditFinding(
                                        check_id=f"live.bind.dnskey.{zone_name}",
                                        category="bind",
                                        severity="warn",
                                        server=server_name,
                                        title=f"No live DNSKEY served for '{zone_name}'",
                                        detail="Ensure `named` signed the zone cleanly.",
                                    )
                                )

            # 3. dhcpd -t
            dt_cmd = f"dhcpd -t -cf {shlex.quote(server_cfg.paths.dhcpd_conf)}"
            dt_res = transport.run(dt_cmd, sudo=True)
            if dt_res.returncode == 0:
                findings.append(
                    AuditFinding(
                        check_id="live.dhcp.syntax",
                        category="dhcp",
                        severity="pass",
                        server=server_name,
                        title="Live dhcpd -t passed",
                        detail=server_cfg.paths.dhcpd_conf,
                    )
                )
            else:
                detail = (dt_res.stderr or dt_res.stdout).strip() or f"exit {dt_res.returncode}"
                findings.append(
                    AuditFinding(
                        check_id="live.dhcp.syntax",
                        category="dhcp",
                        severity="fail",
                        server=server_name,
                        title="Live dhcpd -t failed",
                        detail=detail,
                    )
                )

            # 4. AdGuard dig reachability probe
            ag_cmd = (
                f"dig @{shlex.quote(server_cfg.adguard_host)} "
                f"-p {server_cfg.adguard_port} . NS +time=2 +tries=1 +short"
            )
            ag_res = transport.run(ag_cmd)
            if ag_res.returncode == 0 and ag_res.stdout.strip():
                findings.append(
                    AuditFinding(
                        check_id="live.adguard.dig",
                        category="adguard",
                        severity="pass",
                        server=server_name,
                        title="Live AdGuard DNS probe succeeded",
                        detail=f"{server_cfg.adguard_host}:{server_cfg.adguard_port} answered.",
                    )
                )
            else:
                detail = (ag_res.stderr or ag_res.stdout).strip() or f"exit {ag_res.returncode}"
                findings.append(
                    AuditFinding(
                        check_id="live.adguard.dig",
                        category="adguard",
                        severity="fail",
                        server=server_name,
                        title="Live AdGuard DNS probe failed",
                        detail=detail,
                    )
                )

            # 5. Collect local SOA per zone (forward + declared reverse) for AXFR parity check
            live_check_zones = list(_expected_zones(config))
            if named_cfg is not None:
                for rz in _expected_reverse_zones(config):
                    if rz in named_cfg.zones and rz not in live_check_zones:
                        live_check_zones.append(rz)
            for zone_name in live_check_zones:
                soa_cmd = f"dig @127.0.0.1 {shlex.quote(zone_name)} SOA +short +time=2 +tries=1"
                soa_res = transport.run(soa_cmd)
                if soa_res.returncode == 0 and soa_res.stdout.strip():
                    parts = soa_res.stdout.strip().split()
                    if len(parts) >= 3:
                        soa_serials[zone_name][server_name] = parts[2]

        if len(config.servers) >= 2:
            sync_zones = list(_expected_zones(config))
            for rz in _expected_reverse_zones(config):
                if rz in soa_serials and rz not in sync_zones:
                    sync_zones.append(rz)
            for zone_name in sync_zones:
                per_server = soa_serials.get(zone_name, {})
                if len(per_server) < len(config.servers):
                    missing = sorted(set(config.servers) - set(per_server))
                    findings.append(
                        AuditFinding(
                            check_id=f"live.bind.soa_sync.{zone_name}",
                            category="bind",
                            severity="fail",
                            server="cluster",
                            title=f"SOA query failed for '{zone_name}' on {', '.join(missing)}",
                            detail=f"Observed serials: {json.dumps(per_server)}",
                        )
                    )
                elif len(set(per_server.values())) == 1:
                    serial = next(iter(per_server.values()))
                    findings.append(
                        AuditFinding(
                            check_id=f"live.bind.soa_sync.{zone_name}",
                            category="bind",
                            severity="pass",
                            server="cluster",
                            title=f"Live SOA serial synced for '{zone_name}'",
                            detail=f"Serial {serial} matches on all servers.",
                        )
                    )
                else:
                    summary = ", ".join(f"{srv}={ser}" for srv, ser in sorted(per_server.items()))
                    findings.append(
                        AuditFinding(
                            check_id=f"live.bind.soa_sync.{zone_name}",
                            category="bind",
                            severity="warn",
                            server="cluster",
                            title=f"SOA serial drift detected for '{zone_name}'",
                            detail=summary,
                            remediation=(
                                "Check AXFR/NOTIFY logs and `rndc retransfer` on secondary."
                            ),
                        )
                    )
    finally:
        for tr in transports.values():
            tr.close()


def audit_workspace(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str | None = None,
    live: bool = False,
    transport_factory: TransportFactory | None = None,
) -> AuditReport:
    """Audit pulled BIND9 & ISC DHCP configs, failover parity, and optional live checks."""
    resolved_id = resolve_snapshot_id(base_dir, config, snapshot_id)
    snapshot_root = base_dir / config.workspace.snapshots_dir / resolved_id
    report = AuditReport(snapshot_id=resolved_id, live_checks_run=live)

    has_secondary = any(s.role == "secondary" for s in config.servers.values())
    named_configs: dict[str, NamedConfig] = {}
    dhcp_configs: dict[str, DhcpConfig] = {}

    for server_name, server_cfg in config.servers.items():
        files_root = snapshot_root / server_name / "files"
        diag_dir = snapshot_root / server_name / "diagnostics"
        if not files_root.is_dir():
            report.findings.append(
                AuditFinding(
                    check_id="snapshot.server_dir",
                    category="snapshot",
                    severity="fail",
                    server=server_name,
                    title=f"Missing server files in snapshot '{resolved_id}'",
                    detail=f"Directory not found: {files_root}",
                )
            )
            continue

        loader = make_snapshot_file_loader(files_root)

        named_text = loader(server_cfg.paths.named_conf)
        if named_text is None:
            report.findings.append(
                AuditFinding(
                    check_id="bind.named_conf",
                    category="bind",
                    severity="fail",
                    server=server_name,
                    title="named.conf missing from snapshot",
                    detail=f"Expected {server_cfg.paths.named_conf}",
                )
            )
        else:
            named_cfg = parse_named_conf(
                named_text,
                source_path=server_cfg.paths.named_conf,
                file_loader=loader,
            )
            named_configs[server_name] = named_cfg
            _audit_bind_server(
                server_name=server_name,
                server_cfg=server_cfg,
                config=config,
                named_cfg=named_cfg,
                file_loader=loader,
                has_secondary=has_secondary,
                findings=report.findings,
            )

        dhcp_text = loader(server_cfg.paths.dhcpd_conf)
        if dhcp_text is None:
            report.findings.append(
                AuditFinding(
                    check_id="dhcp.dhcpd_conf",
                    category="dhcp",
                    severity="fail",
                    server=server_name,
                    title="dhcpd.conf missing from snapshot",
                    detail=f"Expected {server_cfg.paths.dhcpd_conf}",
                )
            )
        else:
            dhcp_cfg = parse_dhcpd_conf(
                dhcp_text,
                source_path=server_cfg.paths.dhcpd_conf,
                file_loader=loader,
            )
            dhcp_configs[server_name] = dhcp_cfg
            sysconfig_text = loader(server_cfg.paths.dhcpd_sysconfig)
            _audit_dhcp_server(
                server_name=server_name,
                server_cfg=server_cfg,
                config=config,
                dhcp_cfg=dhcp_cfg,
                sysconfig_content=sysconfig_text,
                findings=report.findings,
            )

        _audit_snapshot_diagnostics(
            server_name=server_name,
            server_cfg=server_cfg,
            diag_dir=diag_dir,
            findings=report.findings,
        )

    primaries = [name for name, cfg in config.servers.items() if cfg.role == "primary"]
    secondaries = [name for name, cfg in config.servers.items() if cfg.role == "secondary"]
    if primaries and secondaries:
        pri_name = primaries[0]
        for sec_name in secondaries:
            if pri_name in dhcp_configs and sec_name in dhcp_configs:
                _audit_cluster_dhcp_parity(
                    primary_name=pri_name,
                    primary_dhcp=dhcp_configs[pri_name],
                    secondary_name=sec_name,
                    secondary_dhcp=dhcp_configs[sec_name],
                    findings=report.findings,
                )

    if live:
        _run_live_checks(
            config=config,
            named_configs=named_configs,
            transport_factory=transport_factory or ParamikoTransport,
            findings=report.findings,
        )

    inv_dir = inventory_dir_path(config, base_dir)
    if inventory_exists(inv_dir):
        try:
            inv = load_inventory(inv_dir)
            issues = validate_inventory_policies(inv)
            if not issues:
                report.findings.append(
                    AuditFinding(
                        check_id="inventory.constraints",
                        category="inventory",
                        severity="pass",
                        server="inventory",
                        title="YAML inventory schema & constraints valid",
                        detail=(
                            f"Verified {len(inv.hosts)} host(s) across {len(inv.rooms)} room(s)."
                        ),
                    )
                )
            else:
                for issue in issues:
                    report.findings.append(
                        AuditFinding(
                            check_id=f"inventory.{issue.code}",
                            category="inventory",
                            severity="fail" if issue.severity == "error" else "warn",
                            server="inventory",
                            title=f"Inventory constraint: {issue.code}",
                            detail=issue.message,
                        )
                    )

            # Check for drift between victor.yaml network.* and inventory/network.yaml
            drifts: list[str] = []
            if inv.network.subnet_cidr != config.network.subnet_cidr:
                drifts.append(
                    f"subnet_cidr ({config.network.subnet_cidr} vs {inv.network.subnet_cidr})"
                )
            if inv.network.main_domain.rstrip(".") != config.network.main_domain.rstrip("."):
                drifts.append(
                    f"main_domain ({config.network.main_domain} vs {inv.network.main_domain})"
                )
            if inv.network.lab_domain.rstrip(".") != config.network.lab_domain.rstrip("."):
                drifts.append(
                    f"lab_domain ({config.network.lab_domain} vs {inv.network.lab_domain})"
                )
            if sorted(inv.network.ddns_zones) != sorted(config.network.ddns_zones):
                drifts.append(
                    f"ddns_zones ({config.network.ddns_zones} vs {inv.network.ddns_zones})"
                )
            if inv.network.extra_zones != config.network.extra_zones:
                n_cfg = len(config.network.extra_zones)
                n_inv = len(inv.network.extra_zones)
                drifts.append(f"extra_zones ({n_cfg} vs {n_inv})")
            if drifts:
                report.findings.append(
                    AuditFinding(
                        check_id="inventory.network_drift",
                        category="inventory",
                        severity="warn",
                        server="inventory",
                        title="Drift between victor.yaml and inventory/network.yaml",
                        detail="; ".join(drifts),
                        remediation="Align victor.yaml network.* with inventory/network.yaml.",
                    )
                )
        except ValueError as exc:
            report.findings.append(
                AuditFinding(
                    check_id="inventory.schema",
                    category="inventory",
                    severity="fail",
                    server="inventory",
                    title="Inventory YAML schema validation failed",
                    detail=str(exc),
                )
            )

    return report
