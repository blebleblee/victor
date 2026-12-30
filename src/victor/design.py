"""Read the live servers' BIND and DHCP design into the inventory (ADR 0005).

`network.import_live_design` turns this on. Rules shared by many zones or lab subnets are stored
once; a zone or subnet that breaks its rule is reported, because the build would straighten it.
"""

from __future__ import annotations

import ipaddress
import posixpath
from collections import Counter

from victor.inventory import (
    DhcpServiceSettings,
    LabSubnetSettings,
    ServerDesign,
    UnmanagedZones,
)
from victor.parsers.bind import BindZoneConfig, NamedConfig
from victor.parsers.dhcpd import DhcpConfig, DhcpSubnet

# Zone statements with their own field (or rendered by the template itself).
_ZONE_OWN = frozenset({"type", "file"})
_ZONE_DNSSEC = frozenset({"dnssec-policy", "key-directory", "inline-signing", "checkds"})


def _head(statement: str) -> str:
    return statement.split(" ", 1)[0].rstrip(";").lower()


def lab_subnet_statements(
    net: ipaddress.IPv4Network, domain: str, dns_servers: list[str], lab: LabSubnetSettings
) -> list[str]:
    """Statements of one lab subnet, without its pool."""
    out = [
        f"option subnet-mask {net.netmask};",
        f"option routers {net.network_address + lab.router};",
    ]
    out.append(f'option domain-name "{domain}";')
    if dns_servers:
        out.append(f"option domain-name-servers {', '.join(dns_servers)};")
    out.append(f'ddns-domainname "{domain}";')
    return out


def lab_subnet_range(net: ipaddress.IPv4Network, lab: LabSubnetSettings) -> tuple[str, str]:
    """First and last address of a lab subnet's pool."""
    return str(net.network_address + lab.pool_start), str(net.network_address + lab.pool_end)


def _shared_zone_statements(
    managed: dict[str, BindZoneConfig], skip: frozenset[str], label: str, warnings: list[str]
) -> list[str]:
    """The statements most managed zones have; zones with others are reported."""
    by_zone = {
        name: tuple(s for s in cfg.statements if _head(s) not in skip)
        for name, cfg in managed.items()
    }
    if not by_zone:
        return []
    common = Counter(by_zone.values()).most_common(1)[0][0]
    for name, statements in sorted(by_zone.items()):
        if sorted(statements) != sorted(common):
            warnings.append(
                f"[{label}] zone '{name}' has other statements than most managed zones; "
                "the build gives it the common ones."
            )
    return list(common)


def read_named_design(
    named: NamedConfig, *, server: str, role: str, managed_zones: set[str], warnings: list[str]
) -> ServerDesign:
    """One server's options, includes, common zone statements and unmanaged zones."""
    managed = {n: z for n, z in named.zones.items() if n in managed_zones}
    for name in sorted(managed_zones - set(managed)):
        warnings.append(f"[{server}] zone '{name}' is not declared live; the build adds it.")

    groups: dict[tuple[str, str, tuple[str, ...]], list[str]] = {}
    for name, zone in named.zones.items():
        if name in managed_zones:
            continue
        if zone.zone_type not in ("master", "hint") or not zone.file:
            warnings.append(
                f"[{server}] unmanaged zone '{name}' (type {zone.zone_type}) is not kept: "
                "only master and hint zones with a file are."
            )
            continue
        rest = tuple(s for s in zone.statements if _head(s) not in _ZONE_OWN)
        groups.setdefault((zone.zone_type, zone.file, rest), []).append(name)

    if role == "secondary":
        for name, zone in sorted(managed.items()):
            if zone.file and posixpath.dirname(zone.file) != "slave":
                warnings.append(
                    f"[{server}] zone '{name}' is kept in {zone.file}; the build uses slave/."
                )
    skip = _ZONE_OWN | _ZONE_DNSSEC if role == "primary" else _ZONE_OWN
    return ServerDesign(
        named_options=list(named.option_statements),
        named_includes=list(named.main_includes),
        zone_statements=_shared_zone_statements(managed, skip, server, warnings),
        unmanaged_zones=[
            UnmanagedZones.model_validate(
                {"type": kind, "file": file, "names": names, "statements": list(rest)}
            )
            for (kind, file, rest), names in groups.items()
        ],
    )


def add_dhcp_server_design(
    design: ServerDesign,
    dhcp: DhcpConfig,
    *,
    server: str,
    shared_globals: list[str],
    warnings: list[str],
) -> None:
    """One server's failover port and DDNS `primary`; its other DHCP settings must be shared."""
    peer = next(iter(dhcp.failover_peers.values()), None)
    design.failover_port = peer.port if peer else None
    primaries = Counter(z.primary for z in dhcp.zones if z.primary)
    if primaries:
        design.ddns_primary = primaries.most_common(1)[0][0]
    if len(primaries) > 1:
        warnings.append(
            f"[{server}] dhcpd zone statements name several primaries ({', '.join(primaries)}); "
            f"the build uses {design.ddns_primary}."
        )
    if dhcp.global_statements != shared_globals:
        warnings.append(
            f"[{server}] its global dhcpd.conf statements differ from the primary's; "
            "the build writes the primary's on both servers."
        )


def _lab_settings_from(subnet: DhcpSubnet) -> LabSubnetSettings | None:
    """The router and pool positions a live lab subnet uses, or None when it has no plain pool."""
    if len(subnet.pools) != 1 or len(subnet.pools[0].ranges) != 1 or not subnet.routers:
        return None
    try:
        base = int(ipaddress.IPv4Network(subnet.cidr).network_address)
        first, last = subnet.pools[0].ranges[0]
        return LabSubnetSettings(
            router=int(ipaddress.IPv4Address(subnet.routers[0])) - base,
            pool_start=int(ipaddress.IPv4Address(first)) - base,
            pool_end=int(ipaddress.IPv4Address(last)) - base,
        )
    except ValueError:
        return None


def read_dhcp_design(
    settings: DhcpServiceSettings,
    dhcp: DhcpConfig,
    *,
    main_cidr: str,
    lab_subnets: dict[str, str],
    dns_servers: list[str],
    known_includes: set[str],
    warnings: list[str],
) -> None:
    """The DHCP settings both servers share. `lab_subnets` maps CIDR -> domain."""
    settings.global_statements = list(dhcp.global_statements)
    live = {s.cidr: s for s in dhcp.subnets}
    main = live.get(main_cidr)
    if main is not None:
        settings.subnet_statements = list(main.statements)

    found = [s for c in lab_subnets if (s := live.get(c)) is not None]
    votes = Counter(
        lab.model_dump_json() for s in found if (lab := _lab_settings_from(s)) is not None
    )
    if votes:
        lab = LabSubnetSettings.model_validate_json(votes.most_common(1)[0][0])
        settings.lab_subnets = lab
        for cidr, domain in lab_subnets.items():
            subnet = live.get(cidr)
            if subnet is None:
                warnings.append(f"Lab subnet {cidr} is not in dhcpd.conf; the build adds it.")
                continue
            net = ipaddress.IPv4Network(cidr)
            same = (
                sorted(subnet.statements)
                == sorted(lab_subnet_statements(net, domain, dns_servers, lab))
                and [p.ranges for p in subnet.pools] == [[lab_subnet_range(net, lab)]]
                and not subnet.pools[0].statements
            )
            if not same:
                warnings.append(
                    f"Lab subnet {cidr} ({domain}) differs from the lab rule; "
                    "the build writes it by the rule."
                )
    elif found:
        warnings.append("Lab subnets have no single router and pool; the build leaves them out.")
    for cidr in live:
        if cidr != main_cidr and cidr not in lab_subnets:
            warnings.append(f"Subnet {cidr} belongs to no zone in victor.yaml: not kept.")
    for block in dhcp.unsupported_blocks:
        warnings.append(f"dhcpd.conf block '{block}' is not kept.")
    for path in dhcp.main_includes:
        if path not in known_includes:
            warnings.append(f"dhcpd.conf include {path} is not kept.")
