"""Schema-validated YAML inventory models and persistence for Victor."""

from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from victor.config import HypervisorZoneConfig, VictorConfig
from victor.parsers.dhcpd import normalize_mac

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
ROOM_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$")

HostMode = Literal["static", "reserved", "dynamic"]
HostStatus = Literal["active", "pending", "offline", "retired"]
ZoneKind = str
_CONFIG_UNSAFE_CHARS_RE = re.compile(r"[\r\n\x00]")
_TOKEN_UNSAFE_CHARS_RE = re.compile(r'[\s;{}\r\n\x00"]')


def _validate_single_line(value: str, field_name: str) -> str:
    if _CONFIG_UNSAFE_CHARS_RE.search(value):
        raise ValueError(f"Field '{field_name}' cannot contain newlines or control characters.")
    return value


def _validate_config_token(value: str, field_name: str, *, allow_slash: bool = False) -> str:
    cleaned = _validate_single_line(value.strip(), field_name)
    if not cleaned:
        raise ValueError(f"Field '{field_name}' cannot be empty.")
    if _TOKEN_UNSAFE_CHARS_RE.search(cleaned):
        raise ValueError(
            f"Field '{field_name}' contains unsafe config token characters (whitespace/;/{{/}}/\")."
        )
    if not allow_slash and "/" in cleaned and field_name != "ttl":
        raise ValueError(f"Field '{field_name}' cannot contain '/'.")
    return cleaned


def _count_braces_outside_quotes(stmt: str) -> tuple[int, int]:
    opens = 0
    closes = 0
    in_quotes = False
    escaped = False
    for ch in stmt:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes:
            if ch == "{":
                opens += 1
            elif ch == "}":
                closes += 1
    return opens, closes


def _validate_statements(value: list[str]) -> list[str]:
    """Check verbatim config statements: one line each, braces balanced over the list."""
    depth = 0
    for idx, stmt in enumerate(value):
        _validate_single_line(stmt, f"statements[{idx}]")
        opens, closes = _count_braces_outside_quotes(stmt)
        depth += opens - closes
        if depth < 0:
            raise ValueError("Unbalanced '}' in config statements.")
    if depth != 0:
        raise ValueError("Unclosed '{' in config statements.")
    return value


class DynamicPoolDef(BaseModel):
    """Dynamic DHCP IP range within the managed subnet."""

    start: ipaddress.IPv4Address
    end: ipaddress.IPv4Address
    description: str = ""
    statements: list[str] = Field(default_factory=list, description="Further pool statements.")

    @field_validator("statements")
    @classmethod
    def validate_statements(cls, value: list[str]) -> list[str]:
        return _validate_statements(value)

    @model_validator(mode="after")
    def validate_bounds(self) -> DynamicPoolDef:
        """Ensure start <= end."""
        if int(self.start) > int(self.end):
            raise ValueError(f"Dynamic pool start {self.start} > end {self.end}")
        return self


class LabSubnetSettings(BaseModel):
    """The rule for the DHCP subnet of every `extra_zones[].subnets` entry (offsets in it)."""

    router: int = Field(default=1, ge=1)
    pool_start: int = Field(default=50, ge=1)
    pool_end: int = Field(default=150, ge=1)

    @model_validator(mode="after")
    def validate_bounds(self) -> LabSubnetSettings:
        if self.pool_start > self.pool_end:
            raise ValueError("lab_subnets.pool_start is after pool_end.")
        if self.pool_start <= self.router <= self.pool_end:
            raise ValueError("lab_subnets.router lies inside the pool.")
        return self


class DhcpServiceSettings(BaseModel):
    """ISC DHCP service and failover parameters."""

    authoritative: bool = True
    ddns_update_style: Literal["interim", "standard", "none"] = "interim"
    default_lease_time: int = Field(default=86400, ge=60)
    max_lease_time: int = Field(default=172800, ge=60)
    failover_peer_name: str = "homelab-dhcp"
    failover_port: int = Field(default=647, ge=1, le=65535)
    max_response_delay: int = Field(default=60, ge=1)
    max_unacked_updates: int = Field(default=10, ge=1)
    load_balance_max_seconds: int = Field(default=3, ge=0)
    mclt: int = Field(default=1800, ge=60)
    split: int = Field(default=128, ge=0, le=256)
    ddns_key_name: str | None = None
    ddns_key_include: str | None = None
    dynamic_pools: list[DynamicPoolDef] = Field(default_factory=list)
    global_statements: list[str] = Field(
        default_factory=list,
        description="All global options and boot rules; replaces those victor renders otherwise.",
    )
    subnet_statements: list[str] = Field(
        default_factory=list, description="Statements of the main subnet (with global_statements)."
    )
    lab_subnets: LabSubnetSettings | None = Field(
        default=None, description="Set: every extra zone's subnets get a DHCP subnet by this rule."
    )

    @field_validator("global_statements", "subnet_statements")
    @classmethod
    def validate_statements(cls, value: list[str]) -> list[str]:
        return _validate_statements(value)

    @field_validator("failover_peer_name")
    @classmethod
    def validate_failover_peer_name(cls, value: str) -> str:
        return _validate_config_token(value, "failover_peer_name")

    @field_validator("ddns_key_name")
    @classmethod
    def validate_ddns_key_name(cls, value: str | None) -> str | None:
        return _validate_config_token(value, "ddns_key_name") if value is not None else None

    @field_validator("ddns_key_include")
    @classmethod
    def validate_ddns_key_include(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_config_token(value, "ddns_key_include", allow_slash=True)


class ZoneExtraRecord(BaseModel):
    """Non-host DNS record preserved in a zone (CNAME, MX, TXT, SRV, etc.)."""

    owner: str
    ttl: str | None = None
    rtype: str
    rdata: str

    @field_validator("owner")
    @classmethod
    def validate_owner(cls, value: str) -> str:
        return _validate_config_token(value, "owner", allow_slash=True)

    @field_validator("ttl")
    @classmethod
    def validate_ttl(cls, value: str | None) -> str | None:
        return _validate_config_token(value, "ttl") if value is not None else None

    @field_validator("rtype")
    @classmethod
    def validate_rtype(cls, value: str) -> str:
        return _validate_config_token(value, "rtype").upper()

    @field_validator("rdata")
    @classmethod
    def validate_rdata(cls, value: str) -> str:
        cleaned = _validate_single_line(value.strip(), "rdata")
        if not cleaned:
            raise ValueError("Field 'rdata' cannot be empty.")
        return cleaned


class BindStatementBlockConfig(BaseModel):
    """Semicolon-terminated BIND9 block (`acl`, `logging`, `controls`, `statistics-channels`)."""

    statements: list[str] = Field(default_factory=list)

    @field_validator("statements")
    @classmethod
    def validate_statements(cls, value: list[str]) -> list[str]:
        return _validate_statements(value)


class DnssecPolicyConfig(BindStatementBlockConfig):
    """Named BIND9 `dnssec-policy` block stored in `inventory/network.yaml`."""


class ZoneSettings(BaseModel):
    """Metadata and non-host records for a managed BIND9 zone."""

    name: str
    ttl: str = "1D"
    primary_ns: str | None = None
    admin_email: str | None = None
    serial: int = Field(default=1, ge=0)
    nameservers: list[str] = Field(default_factory=list)
    ddns_enabled: bool = Field(
        default=True,
        description="Deprecated: DDNS enablement is governed by network.ddns_zones.",
    )
    dnssec_policy: str | None = None
    key_directory: str | None = None
    inline_signing: bool = False
    checkds: Literal["yes", "no", "explicit"] | None = None
    extra_records: list[ZoneExtraRecord] = Field(default_factory=list)
    file: str | None = Field(
        default=None,
        description="Zone data file as named.conf names it (relative to the named data directory "
        "or absolute); default master/<zone>.zone.",
    )
    refresh: str = "3H"
    retry: str = "15M"
    expire: str = "1W"
    minimum: str = "1D"

    @field_validator("name", "ttl", "refresh", "retry", "expire", "minimum")
    @classmethod
    def validate_zone_tokens(cls, value: str) -> str:
        return _validate_config_token(value, "zone_setting")

    @field_validator("file")
    @classmethod
    def validate_zone_file(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = _validate_config_token(value, "zone_file", allow_slash=True)
        if ".." in cleaned.split("/"):
            raise ValueError("Field 'zone_file' cannot contain '..'.")
        return cleaned

    @field_validator("primary_ns", "admin_email", "dnssec_policy")
    @classmethod
    def validate_optional_zone_tokens(cls, value: str | None) -> str | None:
        return _validate_config_token(value, "zone_setting") if value is not None else None

    @field_validator("key_directory")
    @classmethod
    def validate_key_directory(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_config_token(value, "key_directory", allow_slash=True)

    @field_validator("nameservers")
    @classmethod
    def validate_nameservers(cls, value: list[str]) -> list[str]:
        return [_validate_config_token(ns, "nameservers") for ns in value]


class UnmanagedZones(BaseModel):
    """Zones victor declares but whose data it does not manage (root hint, empty zones)."""

    type: Literal["master", "hint"] = "master"
    file: str
    names: list[str]
    statements: list[str] = Field(default_factory=list, description="Further zone statements.")

    @field_validator("file")
    @classmethod
    def validate_file(cls, value: str) -> str:
        return _validate_config_token(value, "file", allow_slash=True)

    @field_validator("names")
    @classmethod
    def validate_names(cls, value: list[str]) -> list[str]:
        return [_validate_config_token(name, "zone_name") for name in value]

    @field_validator("statements")
    @classmethod
    def validate_statements(cls, value: list[str]) -> list[str]:
        return _validate_statements(value)


class ServerDesign(BaseModel):
    """What differs between the servers (`network.servers.<name>`, ADR 0005)."""

    named_options: list[str] = Field(
        default_factory=list,
        description="The whole `options` block; replaces the options victor renders otherwise.",
    )
    named_includes: list[str] = Field(default_factory=list)
    zone_statements: list[str] = Field(
        default_factory=list,
        description="Statements of every managed zone besides type, file and DNSSEC settings.",
    )
    unmanaged_zones: list[UnmanagedZones] = Field(default_factory=list)
    ddns_primary: str | None = Field(
        default=None, description="`primary` of the dhcpd `zone` statements on this server."
    )
    failover_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("named_options", "zone_statements")
    @classmethod
    def validate_statements(cls, value: list[str]) -> list[str]:
        return _validate_statements(value)

    @field_validator("named_includes")
    @classmethod
    def validate_includes(cls, value: list[str]) -> list[str]:
        return [_validate_config_token(item, "include", allow_slash=True) for item in value]

    @field_validator("ddns_primary")
    @classmethod
    def validate_ddns_primary(cls, value: str | None) -> str | None:
        return _validate_config_token(value, "ddns_primary") if value is not None else None


class NetworkInventory(BaseModel):
    """Global network topology, DNS zones, and DHCP settings (`inventory/network.yaml`)."""

    version: int = 1
    subnet_cidr: str = "192.168.0.0/23"
    gateway: ipaddress.IPv4Address | None = None
    main_domain: str = "home.arpa"
    lab_domain: str = "lab.home.arpa"
    dns_servers: list[ipaddress.IPv4Address] = Field(default_factory=list)
    ddns_zones: list[str] = Field(default_factory=list)
    extra_zones: list[HypervisorZoneConfig] = Field(default_factory=list)
    dnssec_policies: dict[str, DnssecPolicyConfig] = Field(default_factory=dict)
    acls: dict[str, BindStatementBlockConfig] = Field(default_factory=dict)
    logging: BindStatementBlockConfig | None = None
    controls: BindStatementBlockConfig | None = None
    statistics_channels: BindStatementBlockConfig | None = None
    dnssec_validation: Literal["auto", "yes", "no"] = "auto"
    allow_query: list[str] = Field(default_factory=list)
    allow_recursion: list[str] = Field(default_factory=list)
    extra_key_includes: list[str] = Field(default_factory=list)
    dhcp: DhcpServiceSettings = Field(default_factory=DhcpServiceSettings)
    zones: dict[str, ZoneSettings] = Field(default_factory=dict)
    servers: dict[str, ServerDesign] = Field(
        default_factory=dict, description="Per-server settings, by the server name in victor.yaml."
    )
    auto_delegations: bool = Field(
        default=True,
        description="Add NS records for child zones into their parent zone (off when the live "
        "parent zones carry none: the same servers serve the children).",
    )

    @field_validator("dnssec_policies", "acls")
    @classmethod
    def validate_named_block_keys(cls, value: dict[str, Any]) -> dict[str, Any]:
        for name in value:
            _validate_config_token(name, "bind_block_name")
        return value

    @field_validator("allow_query", "allow_recursion", "extra_key_includes")
    @classmethod
    def validate_named_option_lists(cls, value: list[str]) -> list[str]:
        return [
            _validate_config_token(item, "named_option_item", allow_slash=True) for item in value
        ]

    def allowed_host_networks(self) -> list[ipaddress.IPv4Network]:
        """Return primary `subnet_cidr` plus any routed `extra_zones[].subnets`."""
        nets: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network(self.subnet_cidr, strict=False)]
        for ez in self.extra_zones:
            for cidr in ez.subnets:
                net = ipaddress.IPv4Network(cidr, strict=False)
                if net not in nets:
                    nets.append(net)
        return nets

    def known_zone_keys(self) -> set[str]:
        """Return valid host `zone` identifiers for this inventory."""
        keys: set[str] = {"main", "lab"}
        for ez in self.extra_zones:
            keys.add(ez.domain.lower())
        for z_key in self.zones:
            clean = z_key.strip().lower().rstrip(".")
            if clean and not clean.endswith(".in-addr.arpa"):
                keys.add(clean)
        return keys

    def domain_for_zone(self, zone: str) -> str:
        """Resolve a host's zone identifier (`main`, `lab`, or extra zone domain) to its FQDN."""
        clean = zone.strip().lower().rstrip(".")
        if clean == "main":
            return self.main_domain.rstrip(".")
        if clean == "lab":
            return self.lab_domain.rstrip(".")
        for ez in self.extra_zones:
            if ez.domain.lower() == clean:
                return ez.domain
        if clean in self.zones:
            return self.zones[clean].name.rstrip(".")
        return clean

    def networks_for_zone(self, zone: str) -> list[ipaddress.IPv4Network]:
        """Return IPv4 networks associated with `zone` (`extra_zones` or `subnet_cidr`)."""
        clean = zone.strip().lower().rstrip(".")
        for ez in self.extra_zones:
            if ez.domain.lower() == clean and ez.subnets:
                return [ipaddress.IPv4Network(cidr, strict=False) for cidr in ez.subnets]
        return [ipaddress.IPv4Network(self.subnet_cidr, strict=False)]

    @field_validator("subnet_cidr")
    @classmethod
    def validate_subnet(cls, value: str) -> str:
        """Validate CIDR notation."""
        net = ipaddress.IPv4Network(value, strict=False)
        return str(net)

    @model_validator(mode="after")
    def validate_pools_in_subnet(self) -> NetworkInventory:
        """Verify dynamic DHCP pools lie inside subnet_cidr."""
        net = ipaddress.IPv4Network(self.subnet_cidr, strict=False)
        for pool in self.dhcp.dynamic_pools:
            if pool.start not in net or pool.end not in net:
                raise ValueError(
                    f"Dynamic pool {pool.start}-{pool.end} lies outside subnet {self.subnet_cidr}"
                )
        lab = self.dhcp.lab_subnets
        if lab is not None:
            for ez in self.extra_zones:
                for cidr in ez.subnets:
                    size = ipaddress.IPv4Network(cidr, strict=False).num_addresses
                    if max(lab.router, lab.pool_end) >= size - 1:
                        raise ValueError(f"dhcp.lab_subnets does not fit into {cidr}.")
        return self


class RoomDef(BaseModel):
    """Soft IP block allocation for a room or logical area (`inventory/rooms.yaml`)."""

    description: str = ""
    start_ip: ipaddress.IPv4Address
    end_ip: ipaddress.IPv4Address
    allow_overflow: bool = True
    default_zone: ZoneKind = "main"

    @model_validator(mode="after")
    def validate_range(self) -> RoomDef:
        """Ensure start_ip <= end_ip."""
        if int(self.start_ip) > int(self.end_ip):
            raise ValueError(f"Room start_ip {self.start_ip} > end_ip {self.end_ip}")
        return self


class RoomsFile(BaseModel):
    """Root schema for `inventory/rooms.yaml`."""

    version: int = 1
    rooms: dict[str, RoomDef] = Field(default_factory=dict)

    @field_validator("rooms")
    @classmethod
    def validate_room_ids(cls, value: dict[str, RoomDef]) -> dict[str, RoomDef]:
        """Validate normalized room identifiers."""
        normalized: dict[str, RoomDef] = {}
        for room_id, room in value.items():
            clean = room_id.strip().lower()
            if not ROOM_ID_RE.match(clean):
                raise ValueError(
                    f"Invalid room id '{room_id}'; use lowercase letters, digits, '-' or '_'."
                )
            normalized[clean] = room
        return normalized


class HostEntry(BaseModel):
    """Single managed host entry in `inventory/hosts.yaml`."""

    hostname: str
    zone: ZoneKind = "main"
    ip: ipaddress.IPv4Address | None = None
    mac: str | None = None
    mode: HostMode = "reserved"
    status: HostStatus = "active"
    room: str | None = None
    aliases: list[str] = Field(default_factory=list)
    dns: Literal["static", "ddns"] = Field(
        default="static",
        description="static: victor writes the A/PTR records; ddns: the DHCP server registers the "
        "name itself (A + DHCID), victor writes none and keeps the DHCP-made records.",
    )
    ttl: str | None = Field(default=None, description="TTL of the host's A and PTR records.")
    ptr: bool = Field(default=True, description="Write the reverse PTR record (static hosts).")
    dhcp_name: str | None = Field(
        default=None, description="Name of the dhcpd `host` declaration when it differs."
    )
    dhcp_statements: list[str] | None = Field(
        default=None,
        description="dhcpd statements of the host block besides `hardware ethernet` and "
        "`fixed-address`, verbatim (imported); None: victor's defaults (host-name, ddns-hostname). "
        "A `dynamic` host with a MAC and statements gets a host block without fixed-address.",
    )
    dhcp_disabled: str | None = Field(
        default=None,
        description="Switched-off reservation: the build writes the host block as a comment line "
        "`#<tag> host ...` (dhcpd ignores it) with this text as the tag, e.g. `OFF-20261216` "
        "(may be empty). Only for `retired` hosts with a MAC: they make no DNS records and take "
        "no part in the address/MAC uniqueness checks.",
    )
    description: str = ""
    last_seen: str | None = None
    last_discovery_at: str | None = None
    source: str | None = None

    @field_validator("zone")
    @classmethod
    def validate_zone(cls, value: str) -> str:
        """Normalize zone identifier (`main`, `lab`, or extra zone domain)."""
        clean = value.strip().lower().rstrip(".")
        if not clean:
            raise ValueError("Host zone cannot be empty.")
        return clean

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        """Ensure valid RFC-1123 DNS host label."""
        clean = value.strip().lower()
        if not HOSTNAME_RE.match(clean):
            raise ValueError(
                f"Invalid hostname '{value}'; must be a valid DNS label (a-z, 0-9, '-')."
            )
        return clean

    @field_validator("mac")
    @classmethod
    def validate_mac(cls, value: str | None) -> str | None:
        """Normalize and validate Ethernet MAC addresses."""
        if value is None:
            return None
        norm = normalize_mac(value)
        if not MAC_RE.match(norm):
            raise ValueError(f"Invalid MAC address '{value}'; expected xx:xx:xx:xx:xx:xx.")
        return norm

    @field_validator("dhcp_name")
    @classmethod
    def validate_dhcp_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_config_token(value, "dhcp_name")

    @field_validator("dhcp_statements")
    @classmethod
    def validate_dhcp_statements(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        out = []
        for stmt in value:
            cleaned = _validate_single_line(stmt.strip(), "dhcp_statements")
            if not cleaned or any(c in cleaned for c in ";{}") or cleaned.count('"') % 2:
                raise ValueError(f"Invalid dhcpd host statement {stmt!r}.")
            out.append(cleaned)
        return out

    @field_validator("dhcp_disabled")
    @classmethod
    def validate_dhcp_disabled(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if re.search(r"\s", value) or _CONFIG_UNSAFE_CHARS_RE.search(value):
            raise ValueError("Field 'dhcp_disabled' must be one tag without whitespace.")
        return value

    @model_validator(mode="after")
    def validate_dhcp_disabled_host(self) -> HostEntry:
        if self.dhcp_disabled is not None:
            if self.status != "retired":
                raise ValueError(
                    f"Host '{self.hostname}' has dhcp_disabled set: its status must be 'retired'."
                )
            if self.mac is None:
                raise ValueError(
                    f"Host '{self.hostname}' has dhcp_disabled set but no MAC address."
                )
        return self

    @field_validator("ttl")
    @classmethod
    def validate_host_ttl(cls, value: str | None) -> str | None:
        """TTL token (seconds or BIND units such as 1H)."""
        if value is None:
            return None
        if not re.fullmatch(r"(?i)(\d+[smhdw]?)+", value.strip()):
            raise ValueError(f"Invalid TTL '{value}'.")
        return value.strip()

    @field_validator("aliases")
    @classmethod
    def validate_aliases(cls, value: list[str]) -> list[str]:
        """Validate CNAME aliases as DNS labels."""
        cleaned: list[str] = []
        for alias in value:
            norm = alias.strip().lower()
            if not HOSTNAME_RE.match(norm):
                raise ValueError(f"Invalid alias hostname '{alias}'.")
            if norm not in cleaned:
                cleaned.append(norm)
        return cleaned


class HostsFile(BaseModel):
    """Root schema for `inventory/hosts.yaml`."""

    version: int = 1
    hosts: list[HostEntry] = Field(default_factory=list)


class InventoryIssue(BaseModel):
    """Policy or structural constraint issue found across inventory files."""

    severity: Literal["warn", "error"]
    code: str
    message: str


class Inventory(BaseModel):
    """Aggregated Source of Truth across network.yaml, rooms.yaml, and hosts.yaml."""

    network: NetworkInventory = Field(default_factory=NetworkInventory)
    rooms: dict[str, RoomDef] = Field(default_factory=dict)
    hosts: list[HostEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_uniqueness_and_bounds(self) -> Inventory:
        """Enforce unique hostnames per zone, unique active IPs/MACs, and subnet bounds."""
        allowed_nets = self.network.allowed_host_networks()
        valid_zones = self.network.known_zone_keys()

        for room_id, room in self.rooms.items():
            if not any(room.start_ip in net and room.end_ip in net for net in allowed_nets):
                allowed_str = ", ".join(str(n) for n in allowed_nets)
                raise ValueError(
                    f"Room '{room_id}' ({room.start_ip}-{room.end_ip}) "
                    f"lies outside configured subnet(s) {allowed_str}."
                )

        seen_names: set[tuple[str, str]] = set()
        seen_ips: dict[ipaddress.IPv4Address, str] = {}
        seen_macs: dict[str, str] = {}

        for host in self.hosts:
            if host.zone not in valid_zones:
                raise ValueError(
                    f"Host '{host.hostname}' references unknown zone '{host.zone}'. "
                    f"Known zones: {', '.join(sorted(valid_zones))}."
                )

            name_key = (host.hostname, host.zone)
            if name_key in seen_names:
                raise ValueError(f"Duplicate host '{host.hostname}' in zone '{host.zone}'.")
            seen_names.add(name_key)

            if host.status == "retired":
                continue

            if host.ip is not None:
                matched_net = next((net for net in allowed_nets if host.ip in net), None)
                if matched_net is None:
                    allowed_str = ", ".join(str(n) for n in allowed_nets)
                    raise ValueError(
                        f"Host '{host.hostname}' IP {host.ip} is outside {allowed_str}."
                    )
                if host.ip in (matched_net.network_address, matched_net.broadcast_address):
                    raise ValueError(
                        f"Host '{host.hostname}' IP {host.ip} cannot be network or broadcast "
                        f"address of {matched_net}."
                    )
                if host.mode in ("static", "reserved"):
                    if host.ip in seen_ips:
                        raise ValueError(
                            f"Duplicate IP {host.ip} assigned to both "
                            f"'{seen_ips[host.ip]}' and '{host.hostname}'."
                        )
                    seen_ips[host.ip] = host.hostname

            if host.mac is not None:
                if host.mac in seen_macs:
                    raise ValueError(
                        f"Duplicate MAC {host.mac} assigned to both "
                        f"'{seen_macs[host.mac]}' and '{host.hostname}'."
                    )
                seen_macs[host.mac] = host.hostname

            if host.mode in ("static", "reserved") and host.status == "active" and host.ip is None:
                raise ValueError(
                    f"Active {host.mode} host '{host.hostname}' must have an IP address."
                )
            if host.mode == "reserved" and host.status == "active" and host.mac is None:
                raise ValueError(
                    f"Active DHCP reserved host '{host.hostname}' must have a MAC address."
                )

        return self

    def sort_hosts(self) -> None:
        """Sort hosts deterministically by IP, zone, and hostname for clean Git diffs."""
        self.hosts.sort(
            key=lambda h: (
                0 if h.status != "retired" else 1,
                int(h.ip) if h.ip is not None else 2**32,
                h.zone,
                h.hostname,
            )
        )


def validate_inventory_policies(inventory: Inventory) -> list[InventoryIssue]:
    """Check soft policy constraints (room overlaps, overflow, pool overlaps, unknown rooms)."""
    issues: list[InventoryIssue] = []

    # Pairwise room overlap check
    room_items = sorted(inventory.rooms.items(), key=lambda item: int(item[1].start_ip))
    for i, (id_a, room_a) in enumerate(room_items):
        for id_b, room_b in room_items[i + 1 :]:
            if int(room_a.start_ip) <= int(room_b.end_ip) and int(room_b.start_ip) <= int(
                room_a.end_ip
            ):
                ov_start = ipaddress.IPv4Address(max(int(room_a.start_ip), int(room_b.start_ip)))
                ov_end = ipaddress.IPv4Address(min(int(room_a.end_ip), int(room_b.end_ip)))
                issues.append(
                    InventoryIssue(
                        severity="error",
                        code="room.overlap",
                        message=(f"Rooms '{id_a}' and '{id_b}' overlap on {ov_start}-{ov_end}."),
                    )
                )

    for host in inventory.hosts:
        if host.status == "retired":
            continue
        if host.room is not None:
            room = inventory.rooms.get(host.room)
            if room is None:
                issues.append(
                    InventoryIssue(
                        severity="warn",
                        code="host.unknown_room",
                        message=f"Host '{host.hostname}' references undefined room '{host.room}'.",
                    )
                )
            elif host.ip is not None and not (
                int(room.start_ip) <= int(host.ip) <= int(room.end_ip)
            ):
                issues.append(
                    InventoryIssue(
                        severity="warn",
                        code="host.room_overflow",
                        message=(
                            f"Host '{host.hostname}' ({host.ip}) overflows room "
                            f"'{host.room}' ({room.start_ip}-{room.end_ip})."
                        ),
                    )
                )

        if host.ip is not None and host.mode in ("static", "reserved"):
            for pool in inventory.network.dhcp.dynamic_pools:
                if int(pool.start) <= int(host.ip) <= int(pool.end):
                    issues.append(
                        InventoryIssue(
                            severity="error",
                            code="host.pool_overlap",
                            message=(
                                f"Host '{host.hostname}' ({host.ip}) overlaps dynamic pool "
                                f"{pool.start}-{pool.end}."
                            ),
                        )
                    )

    return issues


def _dump_yaml(model: BaseModel) -> str:
    payload: dict[str, Any] = model.model_dump(mode="json", exclude_none=True)
    return yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)


def inventory_dir_path(config: VictorConfig, base_dir: Path) -> Path:
    """Return the resolved inventory directory path for a workspace."""
    return base_dir / config.workspace.inventory_dir


def inventory_exists(inv_dir: Path) -> bool:
    """Return True if any core inventory YAML file exists."""
    return any((inv_dir / name).is_file() for name in ("network.yaml", "rooms.yaml", "hosts.yaml"))


def load_inventory(inv_dir: Path) -> Inventory:
    """Load and validate inventory/network.yaml, rooms.yaml, and hosts.yaml."""
    net_path = inv_dir / "network.yaml"
    rooms_path = inv_dir / "rooms.yaml"
    hosts_path = inv_dir / "hosts.yaml"

    if not any(p.is_file() for p in (net_path, rooms_path, hosts_path)):
        raise FileNotFoundError(
            f"No inventory YAML files found in {inv_dir}. Run 'victor import' first."
        )

    network = NetworkInventory()
    if net_path.is_file():
        raw_net = yaml.safe_load(net_path.read_text(encoding="utf-8")) or {}
        network = NetworkInventory.model_validate(raw_net)

    rooms: dict[str, RoomDef] = {}
    if rooms_path.is_file():
        raw_rooms = yaml.safe_load(rooms_path.read_text(encoding="utf-8")) or {}
        rooms = RoomsFile.model_validate(raw_rooms).rooms

    hosts: list[HostEntry] = []
    if hosts_path.is_file():
        raw_hosts = yaml.safe_load(hosts_path.read_text(encoding="utf-8")) or {}
        hosts = HostsFile.model_validate(raw_hosts).hosts

    return Inventory(network=network, rooms=rooms, hosts=hosts)


def _atomic_write_text(dest: Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def save_inventory(inventory: Inventory, inv_dir: Path) -> None:
    """Validate and write inventory YAML files atomically per file with deterministic order."""
    validated = Inventory.model_validate(inventory.model_dump())
    validated.sort_hosts()
    sorted_rooms = dict(
        sorted(validated.rooms.items(), key=lambda item: (int(item[1].start_ip), item[0]))
    )

    inv_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(inv_dir / "network.yaml", _dump_yaml(validated.network))
    _atomic_write_text(inv_dir / "rooms.yaml", _dump_yaml(RoomsFile(rooms=sorted_rooms)))
    _atomic_write_text(inv_dir / "hosts.yaml", _dump_yaml(HostsFile(hosts=validated.hosts)))


# --- Carried server files -------------------------------------------------------------------------
# Parts of the live configuration that victor does not model (named.conf with its options, logging,
# ACLs and zone statements, its include files, and the data files of unmanaged zones such as the
# root hint or the RFC 1918 empty zones) are imported verbatim to
# `inventory/carried/<server>/<path>`
# and written back unchanged by `victor build`. Key material is never carried.

CARRIED_DIRNAME = "carried"
_CARRIED_SECRET_RE = re.compile(
    r"\bsecret\s+\"|-----BEGIN [A-Z ]*PRIVATE KEY-----|^Private-key-format:", re.MULTILINE
)


def carried_secret_reason(remote_path: str, content: bytes) -> str | None:
    """Why a file must not be carried into the inventory (Git), or None."""
    base = remote_path.rsplit("/", 1)[-1]
    if base.endswith((".private", ".key", ".state")) or base == "rndc.key":
        return "key file name"
    if _CARRIED_SECRET_RE.search(content.decode("utf-8", errors="replace")):
        return "contains key material"
    return None


def carried_root(inv_dir: Path, server: str) -> Path:
    return inv_dir / CARRIED_DIRNAME / server


def load_carried_files(inv_dir: Path, server: str) -> dict[str, bytes]:
    """Map remote absolute path -> content for one server's carried files (empty when none)."""
    root = carried_root(inv_dir, server)
    if not root.is_dir():
        return {}
    out: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            remote = "/" + path.relative_to(root).as_posix()
            content = path.read_bytes()
            reason = carried_secret_reason(remote, content)
            if reason is not None:
                raise ValueError(f"Carried file {path} refused: {reason}.")
            out[remote] = content
    return out


def save_carried_files(inv_dir: Path, server: str, files: dict[str, bytes]) -> None:
    """Replace one server's carried files."""
    root = carried_root(inv_dir, server)
    if root.exists():
        for path in sorted(root.rglob("*"), reverse=True):
            if path.is_file() or path.is_symlink():
                path.unlink()
            else:
                path.rmdir()
    for remote, content in files.items():
        reason = carried_secret_reason(remote, content)
        if reason is not None:
            raise ValueError(f"Refusing to carry {remote}: {reason}.")
        rel = remote.lstrip("/")
        if not rel or ".." in rel.split("/"):
            raise ValueError(f"Invalid carried path {remote!r}.")
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
