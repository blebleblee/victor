"""Parsers for BIND9 and ISC DHCP configurations, zone files, and leases."""

from victor.parsers.bind import (
    BindForwarder,
    BindSoaRecord,
    BindZoneConfig,
    BindZoneFile,
    BindZoneRecord,
    NamedConfig,
    parse_named_conf,
    parse_zone_file,
)
from victor.parsers.dhcpd import (
    DhcpConfig,
    DhcpFailoverPeer,
    DhcpHostReservation,
    DhcpLease,
    DhcpPool,
    DhcpSubnet,
    DhcpZoneUpdate,
    parse_dhcpd_conf,
    parse_dhcpd_leases,
)

__all__ = [
    "BindForwarder",
    "BindSoaRecord",
    "BindZoneConfig",
    "BindZoneFile",
    "BindZoneRecord",
    "DhcpConfig",
    "DhcpFailoverPeer",
    "DhcpHostReservation",
    "DhcpLease",
    "DhcpPool",
    "DhcpSubnet",
    "DhcpZoneUpdate",
    "NamedConfig",
    "parse_dhcpd_conf",
    "parse_dhcpd_leases",
    "parse_named_conf",
    "parse_zone_file",
]
