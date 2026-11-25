"""ISC DHCP configuration and failover parity checks for `victor audit`."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from victor.audit_models import AuditFinding, is_expected_skipped_include
from victor.config import ServerConfig, VictorConfig
from victor.parsers.dhcpd import DhcpConfig, DhcpHostReservation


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


def audit_dhcp_server(
    *,
    server_name: str,
    server_cfg: ServerConfig,
    config: VictorConfig,
    dhcp_cfg: DhcpConfig,
    sysconfig_content: str | None,
    findings: list[AuditFinding],
) -> None:
    """Audit a single server's parsed dhcpd configuration and SLES sysconfig."""
    unexpected_missing = [
        inc for inc in dhcp_cfg.missing_includes if not is_expected_skipped_include(inc)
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


def audit_cluster_dhcp_parity(
    *,
    primary_name: str,
    primary_dhcp: DhcpConfig,
    secondary_name: str,
    secondary_dhcp: DhcpConfig,
    findings: list[AuditFinding],
) -> None:
    """Compare failover peers, dynamic pool ranges, and static reservations across servers."""
    p_peers = primary_dhcp.failover_peers
    s_peers = secondary_dhcp.failover_peers
    has_pools = any(
        pool.ranges
        for sub in (*primary_dhcp.subnets, *secondary_dhcp.subnets)
        for pool in sub.pools
    )

    if not p_peers and not s_peers and not has_pools:
        findings.append(
            AuditFinding(
                check_id="dhcp.failover.configured",
                category="dhcp",
                severity="pass",
                server="cluster",
                title="DHCP failover not needed (static reservations only)",
                detail=(
                    "Neither server defines dynamic DHCP pools; "
                    "reservations stay synchronized without failover."
                ),
            )
        )
    elif not p_peers or not s_peers:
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
