"""BIND9 server and zone-file checks for `victor audit`."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable

from victor.audit_models import (
    AuditFinding,
    expected_reverse_zones,
    expected_zones,
    is_expected_skipped_include,
)
from victor.config import ServerConfig, VictorConfig, is_secret_key_path
from victor.parsers.bind import (
    BindZoneConfig,
    NamedConfig,
    parse_zone_file,
    resolve_bind_zone_path,
)


def _audit_adguard_forwarders(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    named_cfg: NamedConfig,
    findings: list[AuditFinding],
) -> None:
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


def _audit_reverse_zone_declarations(
    *,
    server_name: str,
    expected_type: str,
    config: VictorConfig,
    named_cfg: NamedConfig,
    findings: list[AuditFinding],
) -> None:
    for rev_zone in expected_reverse_zones(config):
        rz = named_cfg.zones.get(rev_zone.lower())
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


def _audit_primary_zone_acls_and_dnssec(
    *,
    server_name: str,
    zone_name: str,
    zone: BindZoneConfig,
    config: VictorConfig,
    named_cfg: NamedConfig,
    has_secondary: bool,
    findings: list[AuditFinding],
) -> None:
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
                detail="A secondary server is configured, but no allow-transfer ACL was found.",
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

    has_allow_update = any(entry.strip().lower() not in ("", "none") for entry in zone.allow_update)
    is_dynamic = has_allow_update or bool(zone.update_policy)

    if zone_name in config.network.ddns_zones and not is_dynamic:
        findings.append(
            AuditFinding(
                check_id=f"bind.zone.{zone_name}.ddns",
                category="bind",
                severity="warn",
                server=server_name,
                title=f"DDNS zone '{zone_name}' lacks allow-update/update-policy",
                detail="Zone is listed in network.ddns_zones, but named.conf has no update ACL.",
                remediation="Configure `allow-update { key ...; };` or `update-policy`.",
            )
        )

    if zone.dnssec_policy:
        if (
            zone.dnssec_policy not in ("default", "insecure", "none")
            and zone.dnssec_policy not in named_cfg.dnssec_policies
        ):
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{zone_name}.dnssec_policy",
                    category="bind",
                    severity="fail",
                    server=server_name,
                    title=f"Undefined dnssec-policy '{zone.dnssec_policy}' on '{zone_name}'",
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
                    title=f"DNSSEC policy '{zone.dnssec_policy}' configured on '{zone_name}'",
                    detail=(
                        f"inline-signing={'yes' if zone.inline_signing else 'no'}, "
                        f"key-directory={zone.key_directory or named_cfg.directory}"
                    ),
                )
            )
        if zone.dnssec_policy != "none" and not is_dynamic and not zone.inline_signing:
            findings.append(
                AuditFinding(
                    check_id=f"bind.zone.{zone_name}.inline_signing",
                    category="bind",
                    severity="warn",
                    server=server_name,
                    title=f"Static DNSSEC zone '{zone_name}' lacks inline-signing yes",
                    detail=(
                        "BIND 9.18 requires `inline-signing yes;` for static zones "
                        "using `dnssec-policy`."
                    ),
                    remediation="Add `inline-signing yes;` to the static zone declaration.",
                )
            )


def _audit_primary_zone_file(
    *,
    server_name: str,
    zone_name: str,
    zone: BindZoneConfig,
    config: VictorConfig,
    named_cfg: NamedConfig,
    file_loader: Callable[[str], str | None],
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    findings: list[AuditFinding],
) -> None:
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
        return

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
        return

    parsed_zone = parse_zone_file(
        zone_text,
        origin=zone_name,
        source_path=resolved_path,
        directory=named_cfg.directory,
        file_loader=file_loader,
    )
    if parsed_zone.warnings:
        findings.append(
            AuditFinding(
                check_id=f"bind.zonefile.{zone_name}.warnings",
                category="bind",
                severity="warn",
                server=server_name,
                title=f"Zone file '{zone_name}' directive or syntax warning(s)",
                detail="; ".join(parsed_zone.warnings),
            )
        )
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

    has_inline_dnskey = any(r.rtype == "DNSKEY" for r in parsed_zone.records)
    legacy_key_includes = [inc for inc in parsed_zone.missing_includes if is_secret_key_path(inc)]
    if legacy_key_includes or (zone.dnssec_policy and has_inline_dnskey):
        if legacy_key_includes and not (zone.dnssec_policy and has_inline_dnskey):
            title = f"Zone '{zone_name}' references skipped legacy key $INCLUDE(s)"
            detail = (
                f"Skipped key include(s): {', '.join(legacy_key_includes)}. "
                "Migrate manual DNSKEY/K*.key includes to BIND9 `dnssec-policy`."
            )
        else:
            title = f"Raw zone '{zone_name}' contains inline DNSKEY record(s)"
            detail = (
                "Zone uses `dnssec-policy`; verify whether hardcoded DNSKEY "
                "records are retired legacy artifacts."
            )
        findings.append(
            AuditFinding(
                check_id=f"bind.zonefile.{zone_name}.legacy_dnskey",
                category="bind",
                severity="info",
                server=server_name,
                title=title,
                detail=detail,
            )
        )

    clean_zone = zone_name.strip().lower().rstrip(".") or "."
    hosted_zones = {
        z_key.strip().lower().rstrip(".")
        for z_key, z_decl in named_cfg.zones.items()
        if z_decl.zone_type in ("master", "slave")
    }
    child_zones = sorted(
        (
            z
            for z in hosted_zones
            if z != clean_zone and (clean_zone == "." or z.endswith(f".{clean_zone}"))
        ),
        key=len,
        reverse=True,
    )
    glue_by_child: dict[str, set[str]] = {}
    for rec in parsed_zone.records:
        if rec.rtype != "NS":
            continue
        rec_fqdn = rec.fqdn.strip().lower().rstrip(".")
        if rec_fqdn in child_zones:
            target = rec.rdata.strip().lower().rstrip(".")
            if target == rec_fqdn or target.endswith(f".{rec_fqdn}"):
                glue_by_child.setdefault(rec_fqdn, set()).add(target)

    occluded: list[tuple[str, str]] = []
    out_of_zone: list[str] = []
    for rec in parsed_zone.records:
        rec_fqdn = rec.fqdn.strip().lower().rstrip(".")
        if clean_zone != "." and rec_fqdn != clean_zone and not rec_fqdn.endswith(f".{clean_zone}"):
            out_of_zone.append(f"{rec.fqdn} {rec.rtype} {rec.rdata}")
            continue
        for child in child_zones:
            if rec_fqdn == child or rec_fqdn.endswith(f".{child}"):
                is_cut_record = rec_fqdn == child and rec.rtype in ("NS", "DS")
                is_glue = rec.rtype in ("A", "AAAA") and rec_fqdn in glue_by_child.get(child, set())
                if not is_cut_record and not is_glue:
                    occluded.append((child, f"{rec.fqdn} {rec.rtype} {rec.rdata}"))
                break

    if occluded:
        children_summary = ", ".join(sorted({child for child, _ in occluded}))
        samples = "; ".join(desc for _, desc in occluded[:5])
        suffix = f" (+{len(occluded) - 5} more)" if len(occluded) > 5 else ""
        findings.append(
            AuditFinding(
                check_id=f"bind.zonefile.{zone_name}.occluded_records",
                category="bind",
                severity="fail",
                server=server_name,
                title=(
                    f"{len(occluded)} hidden record(s) in '{zone_name}' occluded by child zone(s)"
                ),
                detail=f"Child zone(s): {children_summary}. Examples: {samples}{suffix}",
                remediation=(
                    "Move non-delegation records into their child zone file and keep only "
                    "`NS`, `DS`, and in-bailiwick glue in the parent zone."
                ),
            )
        )

    if out_of_zone:
        samples = "; ".join(out_of_zone[:5])
        suffix = f" (+{len(out_of_zone) - 5} more)" if len(out_of_zone) > 5 else ""
        findings.append(
            AuditFinding(
                check_id=f"bind.zonefile.{zone_name}.out_of_zone",
                category="bind",
                severity="warn",
                server=server_name,
                title=f"{len(out_of_zone)} out-of-zone record(s) in '{zone_name}' ignored by BIND",
                detail=f"Examples: {samples}{suffix}",
                remediation=(
                    f"Move these records to their own zone or qualify owners inside '{zone_name}'."
                ),
            )
        )

    a_by_fqdn: dict[str, set[str]] = defaultdict(set)
    for rec in parsed_zone.records:
        if rec.rtype != "A":
            continue
        a_by_fqdn[rec.fqdn].add(rec.rdata.strip())
        try:
            addr = ipaddress.ip_address(rec.rdata.strip())
            if allowed_nets and not any(addr in net for net in allowed_nets):
                findings.append(
                    AuditFinding(
                        check_id=f"bind.zonefile.{zone_name}.subnet",
                        category="bind",
                        severity="info",
                        server=server_name,
                        title=f"A record outside {config.network.subnet_cidr}",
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


def audit_bind_server(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    config: VictorConfig,
    named_cfg: NamedConfig,
    file_loader: Callable[[str], str | None],
    has_secondary: bool,
    findings: list[AuditFinding],
) -> None:
    """Audit a single server's BIND9 includes, AdGuard forwarders, zones, and zone files."""
    unexpected_missing = [
        inc for inc in named_cfg.missing_includes if not is_expected_skipped_include(inc)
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

    _audit_adguard_forwarders(
        server_name=server_name,
        server_cfg=server_cfg,
        named_cfg=named_cfg,
        findings=findings,
    )

    expected_type = "master" if server_cfg.role == "primary" else "slave"
    allowed_nets = [
        ipaddress.ip_network(cidr, strict=False) for cidr in config.network.all_managed_cidrs()
    ]

    _audit_reverse_zone_declarations(
        server_name=server_name,
        expected_type=expected_type,
        config=config,
        named_cfg=named_cfg,
        findings=findings,
    )

    if named_cfg.duplicate_view_zones:
        findings.append(
            AuditFinding(
                check_id="bind.views.duplicate_zones",
                category="bind",
                severity="warn",
                server=server_name,
                title="Zone(s) defined in multiple BIND9 views",
                detail=", ".join(named_cfg.duplicate_view_zones),
                remediation=(
                    "Victor models a single view per zone; inspect per-view differences "
                    "before importing or building."
                ),
            )
        )

    for zone_name in expected_zones(config):
        zone = named_cfg.zones.get(zone_name.lower())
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
            _audit_primary_zone_acls_and_dnssec(
                server_name=server_name,
                zone_name=zone_name,
                zone=zone,
                config=config,
                named_cfg=named_cfg,
                has_secondary=has_secondary,
                findings=findings,
            )
            _audit_primary_zone_file(
                server_name=server_name,
                zone_name=zone_name,
                zone=zone,
                config=config,
                named_cfg=named_cfg,
                file_loader=file_loader,
                allowed_nets=allowed_nets,
                findings=findings,
            )
        elif not zone.masters:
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
