"""Configuration models and loader for Victor workspaces."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

SAFE_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SKIP_SUFFIXES = (
    ".jnl",
    ".key",
    ".pem",
    ".pid",
    ".sock",
    ".private",
    ".state",
    ".jbk",
    ".signed",
)
SKIP_FILENAMES = {"rndc.key", "dhcpd.key", "ddns.key"}


def is_secret_key_path(remote_path: str) -> bool:
    """Return True for private key, TSIG, or DNSSEC signing key artifacts kept off Git."""
    name = posixpath.basename(remote_path)
    if name in SKIP_FILENAMES or "tsig" in name.lower():
        return True
    if name.startswith("K") and remote_path.endswith((".private", ".key", ".state")):
        return True
    if name.startswith("dsset-"):
        return True
    return remote_path.endswith((".key", ".pem", ".private"))


def is_secret_or_artifact_path(remote_path: str) -> bool:
    """Return True if a remote path is a secret key or binary BIND journal/runtime artifact."""
    return is_secret_key_path(remote_path) or remote_path.endswith(SKIP_SUFFIXES)


def reverse_subnets_for_cidr(subnet_cidr: str) -> list[tuple[str, ipaddress.IPv4Network]]:
    """Return `(rev_origin, ipv4_network)` pairs covering `subnet_cidr` at /24 granularity."""
    net = ipaddress.IPv4Network(subnet_cidr, strict=False)
    if net.prefixlen < 24:
        blocks = list(net.subnets(new_prefix=24))
    elif net.prefixlen > 24:
        blocks = [net.supernet(new_prefix=24)]
    else:
        blocks = [net]

    results: list[tuple[str, ipaddress.IPv4Network]] = []
    for block in blocks:
        octets = str(block.network_address).split(".")
        rev_origin = f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa"
        results.append((rev_origin, block))
    return results


class ServerPaths(BaseModel):
    """Filesystem and systemd paths on a target server (SLES 15 defaults)."""

    named_conf: str = "/etc/named.conf"
    named_include_dir: str = "/etc/named.d"
    named_data_dir: str = "/var/lib/named"
    dhcpd_conf: str = "/etc/dhcpd.conf"
    dhcpd_include: str | None = None
    dhcpd_sysconfig: str = "/etc/sysconfig/dhcpd"
    dhcpd_leases: str = "/var/lib/dhcp/db/dhcpd.leases"
    named_service: str = "named.service"
    dhcpd_service: str = "dhcpd.service"


class ServerConfig(BaseModel):
    """SSH and service settings for a primary or secondary DNS/DHCP host."""

    role: Literal["primary", "secondary"]
    host: str = Field(description="Hostname, IP, or ~/.ssh/config alias")
    ip: ipaddress.IPv4Address | None = Field(
        default=None,
        description="Optional explicit LAN IPv4 when host is an SSH alias",
    )
    port: int = Field(default=22, ge=1, le=65535)
    user: str | None = Field(default=None, description="SSH user; falls back to ~/.ssh/config")
    key_path: Path | None = Field(default=None, description="Optional explicit SSH private key")
    use_sudo: bool = Field(default=False, description="Prefix privileged commands with sudo -n")
    strict_host_key_checking: bool = Field(
        default=True,
        description="Reject unknown SSH host keys not present in known_hosts",
    )
    command_timeout: float = Field(
        default=60.0,
        ge=1.0,
        description="Inactivity timeout in seconds for SSH/SFTP channel reads",
    )
    adguard_host: str = Field(default="127.0.0.1")
    adguard_port: int = Field(default=5353, ge=1, le=65535)
    paths: ServerPaths = Field(default_factory=ServerPaths)


class HypervisorZoneConfig(BaseModel):
    """Additional routed or hypervisor DNS zone hosted on primary and secondary."""

    domain: str
    subnets: list[str] = Field(default_factory=list)
    ddns_enabled: bool = False
    delegated_from: str | None = None

    @field_validator("domain", "delegated_from")
    @classmethod
    def normalize_domain(cls, value: str | None) -> str | None:
        """Strip trailing dots and reject blank domains."""
        if value is None:
            return None
        clean = value.strip().rstrip(".")
        if not clean:
            raise ValueError("Zone domain cannot be empty.")
        return clean

    @field_validator("subnets")
    @classmethod
    def validate_subnets(cls, value: list[str]) -> list[str]:
        """Validate CIDR notation for each routed subnet."""
        return [str(ipaddress.IPv4Network(cidr, strict=False)) for cidr in value]


class NetworkPolicy(BaseModel):
    """Top-level network and zone policy managed by Victor."""

    subnet_cidr: str = Field(default="192.168.0.0/23")
    main_domain: str = Field(default="home.arpa")
    lab_domain: str = Field(default="lab.home.arpa")
    ddns_zones: list[str] = Field(default_factory=list)
    extra_zones: list[HypervisorZoneConfig] = Field(default_factory=list)
    import_live_design: bool = Field(
        default=False,
        description="On import, read each server's BIND options, zone statements and unmanaged "
        "zones, and the DHCP options, PXE rules, ports and lab subnets into network.yaml; build "
        "then renders them from the templates (ADR 0005). A carry_live_* setting wins over it.",
    )
    carry_live_dhcpd_conf: bool = Field(
        default=False,
        description="On import, copy each server's live dhcpd.conf (without host blocks) to "
        "inventory/carried/; build writes it unchanged and puts the host reservations into "
        "paths.dhcpd_include, which the carried file must include.",
    )
    carry_live_named_conf: bool = Field(
        default=False,
        description="On import, copy each server's live named.conf, its include files and the data "
        "files of unmanaged zones to inventory/carried/; build then writes them unchanged instead "
        "of victor's named.conf templates (and refuses when a managed zone is not declared there).",
    )

    @field_validator("subnet_cidr")
    @classmethod
    def validate_cidr(cls, value: str) -> str:
        """Validate IPv4/IPv6 network CIDR notation."""
        network = ipaddress.ip_network(value, strict=False)
        return str(network)

    def all_forward_zones(self) -> list[str]:
        """Return deduplicated list of configured forward zones (`main`, `lab`, `extra_zones`)."""
        zones: list[str] = []
        for raw in (self.main_domain, self.lab_domain, *(z.domain for z in self.extra_zones)):
            clean = raw.strip().rstrip(".")
            if clean and clean not in zones:
                zones.append(clean)
        return zones

    def all_managed_cidrs(self) -> list[str]:
        """Return `subnet_cidr` followed by all deduplicated `extra_zones[].subnets`."""
        cidrs: list[str] = [self.subnet_cidr]
        for zone in self.extra_zones:
            for cidr in zone.subnets:
                if cidr not in cidrs:
                    cidrs.append(cidr)
        return cidrs


class WorkspaceLayout(BaseModel):
    """Relative directories inside a Victor GitOps repository."""

    snapshots_dir: Path = Path("snapshots")
    inventory_dir: Path = Path("inventory")
    generated_dir: Path = Path("generated")


class VictorConfig(BaseModel):
    """Root configuration schema loaded from victor.yaml."""

    version: int = 1
    workspace: WorkspaceLayout = Field(default_factory=WorkspaceLayout)
    network: NetworkPolicy = Field(default_factory=NetworkPolicy)
    servers: dict[str, ServerConfig]

    @field_validator("servers")
    @classmethod
    def validate_servers(cls, value: dict[str, ServerConfig]) -> dict[str, ServerConfig]:
        """Ensure safe server names, at least one server, and at most one primary role."""
        if not value:
            raise ValueError("At least one server must be configured under 'servers'.")
        for name in value:
            if not SAFE_SERVER_NAME_RE.match(name):
                raise ValueError(
                    f"Invalid server name '{name}'; use only letters, digits, '-' or '_'."
                )
        primaries = [name for name, cfg in value.items() if cfg.role == "primary"]
        if len(primaries) > 1:
            raise ValueError(f"Expected at most one primary server, found: {primaries}")
        return value

    def server_ipv4_addresses(self) -> list[ipaddress.IPv4Address]:
        """Return explicit `ip` or IPv4 `host` literals configured across `servers`."""
        addrs: list[ipaddress.IPv4Address] = []
        for srv in self.servers.values():
            candidate = srv.ip
            if candidate is None:
                try:
                    candidate = ipaddress.IPv4Address(srv.host)
                except ipaddress.AddressValueError:
                    continue
            if candidate not in addrs:
                addrs.append(candidate)
        return addrs


def load_config(path: Path) -> VictorConfig:
    """Load and validate a victor.yaml configuration file."""
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected a YAML mapping in {path}")
    return VictorConfig.model_validate(raw)


def render_example_config() -> str:
    """Return a documented example victor.yaml with SLES 15 defaults."""
    return """# Victor workspace configuration (SLES 15 defaults)
version: 1

workspace:
  snapshots_dir: snapshots
  inventory_dir: inventory
  generated_dir: generated

network:
  subnet_cidr: 192.168.0.0/23
  main_domain: example.home
  lab_domain: lab.example.home
  ddns_zones:
    - example.home
    - lab.example.home
  # Optional routed/hypervisor zones hosted on primary and secondary:
  # extra_zones:
  #   - domain: vmhost.lab.example.home
  #     subnets:
  #       - 192.168.50.0/24
  #     ddns_enabled: false
  #     delegated_from: lab.example.home

servers:
  primary:
    role: primary
    host: homelab-primary   # IP, DNS name, or ~/.ssh/config alias
    port: 22
    user: root
    use_sudo: false
    strict_host_key_checking: true
    command_timeout: 60
    adguard_host: 127.0.0.1
    adguard_port: 5353
    paths:
      named_conf: /etc/named.conf
      named_include_dir: /etc/named.d
      named_data_dir: /var/lib/named
      dhcpd_conf: /etc/dhcpd.conf
      dhcpd_sysconfig: /etc/sysconfig/dhcpd
      dhcpd_leases: /var/lib/dhcp/db/dhcpd.leases
      named_service: named.service
      dhcpd_service: dhcpd.service

  secondary:
    role: secondary
    host: homelab-nuc
    port: 22
    user: root
    use_sudo: false
    strict_host_key_checking: true
    command_timeout: 60
    adguard_host: 127.0.0.1
    adguard_port: 5353
"""
