"""Service wiring, syntax, and failover parity auditor for Victor."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

from victor.audit_dhcp import audit_cluster_dhcp_parity, audit_dhcp_server
from victor.audit_live import audit_snapshot_diagnostics, run_live_checks
from victor.audit_models import (
    AuditFinding as AuditFinding,
)
from victor.audit_models import (
    AuditReport as AuditReport,
)
from victor.audit_models import (
    Category as Category,
)
from victor.audit_models import (
    Severity as Severity,
)
from victor.audit_models import (
    TransportFactory as TransportFactory,
)
from victor.audit_models import (
    expected_reverse_zones,
    expected_zones,
    is_expected_skipped_include,
)
from victor.audit_models import (
    resolve_snapshot_id as resolve_snapshot_id,
)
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
from victor.parsers.dhcpd import DhcpConfig, parse_dhcpd_conf
from victor.transport import ParamikoTransport

_is_expected_skipped_include = is_expected_skipped_include
_expected_zones = expected_zones
_expected_reverse_zones = expected_reverse_zones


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
            audit_dhcp_server(
                server_name=server_name,
                server_cfg=server_cfg,
                config=config,
                dhcp_cfg=dhcp_cfg,
                sysconfig_content=sysconfig_text,
                findings=report.findings,
            )

        audit_snapshot_diagnostics(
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
                audit_cluster_dhcp_parity(
                    primary_name=pri_name,
                    primary_dhcp=dhcp_configs[pri_name],
                    secondary_name=sec_name,
                    secondary_dhcp=dhcp_configs[sec_name],
                    findings=report.findings,
                )

    if live:
        run_live_checks(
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
