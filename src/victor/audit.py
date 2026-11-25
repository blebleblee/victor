"""Service wiring, syntax, and failover parity auditor for Victor."""

from __future__ import annotations

from pathlib import Path

from victor.audit_bind import audit_bind_server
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
    resolve_snapshot_id as resolve_snapshot_id,
)
from victor.config import VictorConfig
from victor.inventory import (
    inventory_dir_path,
    inventory_exists,
    load_inventory,
    validate_inventory_policies,
)
from victor.parsers.bind import NamedConfig, make_snapshot_file_loader, parse_named_conf
from victor.parsers.dhcpd import DhcpConfig, parse_dhcpd_conf
from victor.transport import ParamikoTransport


def _audit_inventory_alignment(
    *,
    config: VictorConfig,
    base_dir: Path,
    findings: list[AuditFinding],
) -> None:
    inv_dir = inventory_dir_path(config, base_dir)
    if not inventory_exists(inv_dir):
        return
    try:
        inv = load_inventory(inv_dir)
        issues = validate_inventory_policies(inv)
        if not issues:
            findings.append(
                AuditFinding(
                    check_id="inventory.constraints",
                    category="inventory",
                    severity="pass",
                    server="inventory",
                    title="YAML inventory schema & constraints valid",
                    detail=f"Verified {len(inv.hosts)} host(s) across {len(inv.rooms)} room(s).",
                )
            )
        else:
            for issue in issues:
                findings.append(
                    AuditFinding(
                        check_id=f"inventory.{issue.code}",
                        category="inventory",
                        severity="fail" if issue.severity == "error" else "warn",
                        server="inventory",
                        title=f"Inventory constraint: {issue.code}",
                        detail=issue.message,
                    )
                )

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
            drifts.append(f"lab_domain ({config.network.lab_domain} vs {inv.network.lab_domain})")
        if sorted(inv.network.ddns_zones) != sorted(config.network.ddns_zones):
            drifts.append(f"ddns_zones ({config.network.ddns_zones} vs {inv.network.ddns_zones})")
        if inv.network.extra_zones != config.network.extra_zones:
            drifts.append(
                f"extra_zones ({len(config.network.extra_zones)} vs {len(inv.network.extra_zones)})"
            )
        if drifts:
            findings.append(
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
        findings.append(
            AuditFinding(
                check_id="inventory.schema",
                category="inventory",
                severity="fail",
                server="inventory",
                title="Inventory YAML schema validation failed",
                detail=str(exc),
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
            audit_bind_server(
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

    _audit_inventory_alignment(
        config=config,
        base_dir=base_dir,
        findings=report.findings,
    )

    return report
