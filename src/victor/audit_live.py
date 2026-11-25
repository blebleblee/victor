"""Runtime diagnostics and live SSH checks for `victor audit --live`."""

from __future__ import annotations

import json
import shlex
from collections import defaultdict
from pathlib import Path

from victor.audit_models import (
    AuditFinding,
    TransportFactory,
    expected_reverse_zones,
    expected_zones,
)
from victor.config import ServerConfig, VictorConfig
from victor.parsers.bind import NamedConfig, resolve_bind_zone_path
from victor.transport import RemoteTransport


def audit_snapshot_diagnostics(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    diag_dir: Path,
    findings: list[AuditFinding],
) -> None:
    """Inspect pulled runtime service/socket diagnostics."""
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


def run_live_checks(
    *,
    config: VictorConfig,
    named_configs: dict[str, NamedConfig],
    transport_factory: TransportFactory,
    findings: list[AuditFinding],
) -> None:
    """Execute live remote named-checkconf, checkzone, DNSSEC, dhcpd -t, and dig probes."""
    transports: dict[str, RemoteTransport] = {}
    soa_serials: dict[str, dict[str, str]] = defaultdict(dict)

    try:
        for server_name, server_cfg in config.servers.items():
            transport = transport_factory(server_cfg)
            transports[server_name] = transport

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

            named_cfg = named_configs.get(server_name)
            if server_cfg.role == "primary" and named_cfg is not None:
                checkzone_targets = list(expected_zones(config))
                for rz in expected_reverse_zones(config):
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

            live_check_zones = list(expected_zones(config))
            if named_cfg is not None:
                for rz in expected_reverse_zones(config):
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
            sync_zones = list(expected_zones(config))
            for rz in expected_reverse_zones(config):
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
