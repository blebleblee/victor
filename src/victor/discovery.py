"""Multi-source LAN discovery and safe inventory reconciliation."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from victor.allocator import find_room_for_ip
from victor.audit import resolve_snapshot_id
from victor.config import VictorConfig
from victor.inventory import (
    HOSTNAME_RE,
    MAC_RE,
    HostEntry,
    Inventory,
    inventory_dir_path,
    load_inventory,
    save_inventory,
)
from victor.parsers.dhcpd import normalize_mac, parse_dhcpd_leases

ActiveScanner = Callable[[str], list["DiscoveredDevice"]]

VALID_NEIGH_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}


class DiscoveredDevice(BaseModel):
    """Normalized device observation merged from leases, ARP, or active scan."""

    ip: ipaddress.IPv4Address
    mac: str | None = None
    hostname_hint: str | None = None
    sources: list[str] = Field(default_factory=list)
    observed_at: datetime | None = None


class DiscoveryChange(BaseModel):
    """Single reconciliation event recorded by `victor discover`."""

    action: Literal[
        "new_pending",
        "reactivated",
        "confirmed",
        "marked_offline",
        "enriched_mac",
        "ip_conflict",
        "retired_seen",
    ]
    hostname: str
    ip: str | None = None
    mac: str | None = None
    detail: str


class DiscoveryReport(BaseModel):
    """Structured output of a `victor discover` reconciliation run."""

    snapshot_id: str
    dry_run: bool = False
    observations_count: int = 0
    changes: list[DiscoveryChange] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def summary_counts(self) -> dict[str, int]:
        """Return counts grouped by reconciliation action."""
        counts: dict[str, int] = {
            "new_pending": 0,
            "reactivated": 0,
            "confirmed": 0,
            "marked_offline": 0,
            "enriched_mac": 0,
            "ip_conflict": 0,
            "retired_seen": 0,
        }
        for item in self.changes:
            counts[item.action] = counts.get(item.action, 0) + 1
        return counts


def _valid_mac(raw: str | None) -> str | None:
    if not raw:
        return None
    norm = normalize_mac(raw)
    return norm if MAC_RE.match(norm) else None


def _in_subnet(ip_str: str, subnet: ipaddress.IPv4Network) -> ipaddress.IPv4Address | None:
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ipaddress.AddressValueError:
        return None
    return addr if addr in subnet else None


def parse_ip_neigh_json(
    content: str,
    *,
    subnet: ipaddress.IPv4Network,
    source_label: str = "neigh",
) -> list[DiscoveredDevice]:
    """Parse `ip -j neigh show` JSON output into normalized device observations."""
    raw_text = content.strip()
    if not raw_text:
        return []
    data = json.loads(raw_text)
    if not isinstance(data, list):
        return []

    devices: list[DiscoveredDevice] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        dst = entry.get("dst")
        if not isinstance(dst, str):
            continue
        addr = _in_subnet(dst, subnet)
        if addr is None:
            continue
        states = entry.get("state")
        if isinstance(states, list) and states:
            upper_states = {str(s).upper() for s in states}
            if not (upper_states & VALID_NEIGH_STATES):
                continue
        mac = _valid_mac(entry.get("lladdr") if isinstance(entry.get("lladdr"), str) else None)
        if mac is None:
            continue
        devices.append(DiscoveredDevice(ip=addr, mac=mac, sources=[source_label]))
    return devices


def parse_ip_neigh_text(
    content: str,
    *,
    subnet: ipaddress.IPv4Network,
    source_label: str = "neigh",
) -> list[DiscoveredDevice]:
    """Parse plain-text `ip neigh show` output into normalized device observations."""
    devices: list[DiscoveredDevice] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        addr = _in_subnet(parts[0], subnet)
        if addr is None:
            continue
        if "lladdr" not in parts:
            continue
        ll_idx = parts.index("lladdr")
        if ll_idx + 1 >= len(parts):
            continue
        mac = _valid_mac(parts[ll_idx + 1])
        if mac is None:
            continue
        state_tokens = {tok.upper() for tok in parts[ll_idx + 2 :]}
        if state_tokens and not (state_tokens & VALID_NEIGH_STATES):
            continue
        devices.append(DiscoveredDevice(ip=addr, mac=mac, sources=[source_label]))
    return devices


def parse_nmap_xml(
    xml_content: str,
    *,
    subnet: ipaddress.IPv4Network,
    source_label: str = "nmap",
) -> list[DiscoveredDevice]:
    """Parse `nmap -sn -oX -` XML output into normalized device observations."""
    if not xml_content.strip():
        return []
    root = ET.fromstring(xml_content)
    devices: list[DiscoveredDevice] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is None or status_el.attrib.get("state") != "up":
            continue

        addr: ipaddress.IPv4Address | None = None
        mac: str | None = None
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype")
            raw_addr = addr_el.attrib.get("addr", "")
            if atype == "ipv4":
                addr = _in_subnet(raw_addr, subnet)
            elif atype == "mac":
                mac = _valid_mac(raw_addr)
        if addr is None:
            continue

        hostname_hint: str | None = None
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname_hint = hn_el.attrib.get("name")

        devices.append(
            DiscoveredDevice(
                ip=addr,
                mac=mac,
                hostname_hint=hostname_hint,
                sources=[source_label],
            )
        )
    return devices


def run_nmap_ping_scan(subnet_cidr: str) -> list[DiscoveredDevice]:
    """Run an active `nmap -sn -oX -` discovery scan on the local LAN."""
    nmap_bin = shutil.which("nmap")
    if nmap_bin is None:
        raise FileNotFoundError(
            "nmap is not installed or not on PATH. Install nmap or run without --scan."
        )
    proc = subprocess.run(
        [nmap_bin, "-sn", "-oX", "-", subnet_cidr],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"nmap scan failed: {detail}")
    subnet = ipaddress.IPv4Network(subnet_cidr, strict=False)
    return parse_nmap_xml(proc.stdout, subnet=subnet)


def _read_timestamp(value: str | None) -> datetime:
    if value:
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.min.replace(tzinfo=UTC)


def _snapshot_capture_time(snapshot_root: Path) -> datetime | None:
    manifest = snapshot_root / "manifest.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            created_at = data.get("created_at") if isinstance(data, dict) else None
            if isinstance(created_at, str):
                captured = _read_timestamp(created_at)
                if captured.year > 1:
                    return captured
        except (OSError, ValueError):
            pass
    try:
        return datetime.strptime(snapshot_root.name.split("-", 1)[0], "%Y%m%dT%H%M%SZ").replace(
            tzinfo=UTC
        )
    except ValueError:
        return None


def _lease_is_current(ends: str | None, captured_at: datetime) -> bool:
    if ends in (None, "never"):
        return True
    try:
        if ends.startswith("epoch "):
            return int(ends.removeprefix("epoch ")) > captured_at.timestamp()
        expiry = datetime.strptime(ends, "%Y/%m/%d %H:%M:%S").replace(tzinfo=UTC)
        return expiry > captured_at
    except ValueError:
        return False


def _last_discovery(host: HostEntry) -> datetime:
    return max(_read_timestamp(host.last_discovery_at), _read_timestamp(host.last_seen))


def _merge_observations(
    raw: list[DiscoveredDevice], observed_at: datetime
) -> list[DiscoveredDevice]:
    """Merge duplicate device observations by MAC (or IP when MAC is absent)."""
    by_mac: dict[str, DiscoveredDevice] = {}
    no_mac_by_ip: dict[ipaddress.IPv4Address, DiscoveredDevice] = {}
    ip_to_mac: dict[ipaddress.IPv4Address, str] = {}

    for raw_obs in sorted(raw, key=lambda item: item.observed_at or observed_at):
        obs = raw_obs.model_copy(update={"observed_at": raw_obs.observed_at or observed_at})
        if obs.mac is not None:
            existing = by_mac.get(obs.mac)
            if existing is None:
                merged = DiscoveredDevice(
                    ip=obs.ip,
                    mac=obs.mac,
                    hostname_hint=obs.hostname_hint,
                    sources=list(dict.fromkeys(obs.sources)),
                    observed_at=obs.observed_at,
                )
                by_mac[obs.mac] = merged
            else:
                if not existing.hostname_hint and obs.hostname_hint:
                    existing.hostname_hint = obs.hostname_hint
                for src in obs.sources:
                    if src not in existing.sources:
                        existing.sources.append(src)
                if obs.observed_at != existing.observed_at or any(
                    s.startswith("neigh") or s == "nmap" for s in obs.sources
                ):
                    existing.ip = obs.ip
                existing.observed_at = obs.observed_at
            ip_to_mac[obs.ip] = obs.mac
        else:
            existing_ip = no_mac_by_ip.get(obs.ip)
            if existing_ip is None:
                no_mac_by_ip[obs.ip] = DiscoveredDevice(
                    ip=obs.ip,
                    mac=None,
                    hostname_hint=obs.hostname_hint,
                    sources=list(dict.fromkeys(obs.sources)),
                    observed_at=obs.observed_at,
                )
            else:
                if not existing_ip.hostname_hint and obs.hostname_hint:
                    existing_ip.hostname_hint = obs.hostname_hint
                existing_ip.observed_at = obs.observed_at
                for src in obs.sources:
                    if src not in existing_ip.sources:
                        existing_ip.sources.append(src)

    # Fold MAC-less observations (e.g., unprivileged nmap) into known MAC entries with the same IP.
    final: list[DiscoveredDevice] = list(by_mac.values())
    for ip_addr, obs in no_mac_by_ip.items():
        if ip_addr in ip_to_mac:
            target = by_mac[ip_to_mac[ip_addr]]
            if (
                target.ip == ip_addr
                and target.observed_at
                and obs.observed_at
                and obs.observed_at > target.observed_at
            ):
                target.observed_at = obs.observed_at
            if not target.hostname_hint and obs.hostname_hint:
                target.hostname_hint = obs.hostname_hint
            for src in obs.sources:
                if src not in target.sources:
                    target.sources.append(src)
        else:
            final.append(obs)

    final.sort(key=lambda d: (int(d.ip), d.mac or ""))
    return final


def collect_snapshot_observations(
    config: VictorConfig,
    *,
    snapshot_root: Path,
    subnet: ipaddress.IPv4Network,
    captured_at: datetime,
) -> tuple[list[DiscoveredDevice], list[str]]:
    """Collect active DHCP leases and neighbor/ARP entries from a pulled snapshot."""
    collected: list[DiscoveredDevice] = []
    warnings: list[str] = []

    for server_name, server_cfg in config.servers.items():
        files_root = snapshot_root / server_name / "files"
        diag_dir = snapshot_root / server_name / "diagnostics"

        # 1. Active dhcpd.leases (normal path or SLES 15 chroot path)
        lease_candidates = [
            files_root / server_cfg.paths.dhcpd_leases.lstrip("/"),
            files_root / ("var/lib/dhcp" + server_cfg.paths.dhcpd_leases).lstrip("/"),
        ]
        for lease_path in lease_candidates:
            if lease_path.is_file():
                leases = parse_dhcpd_leases(
                    lease_path.read_text(encoding="utf-8", errors="replace")
                )
                for lease in leases.values():
                    if lease.binding_state != "active" or not _lease_is_current(
                        lease.ends, captured_at
                    ):
                        continue
                    addr = _in_subnet(lease.ip, subnet)
                    mac = _valid_mac(lease.mac)
                    if addr is not None and mac is not None:
                        collected.append(
                            DiscoveredDevice(
                                ip=addr,
                                mac=mac,
                                hostname_hint=lease.client_hostname,
                                sources=[f"lease:{server_name}"],
                            )
                        )
                break
        else:
            warnings.append(f"[{server_name}] DHCP lease snapshot is missing.")

        # 2. Neighbor table (neighbors.json or neighbors.txt)
        neigh_json = diag_dir / "neighbors.json"
        neigh_txt = diag_dir / "neighbors.txt"
        if neigh_json.is_file():
            try:
                content = neigh_json.read_text(encoding="utf-8", errors="replace")
                if not content.lstrip().startswith("["):
                    raise ValueError("expected a JSON array")
                collected.extend(
                    parse_ip_neigh_json(
                        content,
                        subnet=subnet,
                        source_label=f"neigh:{server_name}",
                    )
                )
            except ValueError as exc:
                warnings.append(f"[{server_name}] Could not parse neighbors.json: {exc}")
        elif neigh_txt.is_file():
            collected.extend(
                parse_ip_neigh_text(
                    neigh_txt.read_text(encoding="utf-8", errors="replace"),
                    subnet=subnet,
                    source_label=f"neigh:{server_name}",
                )
            )

        else:
            warnings.append(f"[{server_name}] Neighbor table snapshot is missing.")

    for obs in collected:
        obs.observed_at = captured_at
    return collected, warnings


def _make_unique_hostname(
    *,
    hint: str | None,
    mac: str | None,
    ip: ipaddress.IPv4Address,
    existing_names: set[tuple[str, str]],
) -> str:
    base = ""
    if hint:
        first_label = hint.strip().lower().split(".")[0]
        cleaned = re.sub(r"[^a-z0-9-]", "-", first_label)[:63].strip("-")
        if cleaned and HOSTNAME_RE.match(cleaned):
            base = cleaned

    if not base:
        if mac:
            suffix = mac.replace(":", "")[-6:]
            base = f"unknown-{suffix}"
        else:
            octets = str(ip).split(".")
            base = f"unknown-{octets[-2]}-{octets[-1]}"

    candidate = base
    counter = 2
    while (candidate, "main") in existing_names:
        suffix_str = f"-{counter}"
        candidate = f"{base[: 63 - len(suffix_str)]}{suffix_str}"
        counter += 1
    existing_names.add((candidate, "main"))
    return candidate


def reconcile_discovery(
    inventory: Inventory,
    observations: list[DiscoveredDevice],
    *,
    snapshot_id: str,
    dry_run: bool = False,
    mark_offline: bool = True,
    now: datetime | None = None,
    absence_at: datetime | None = None,
) -> DiscoveryReport:
    """Reconcile multi-source LAN observations safely against inventory."""
    run_at = (now or datetime.now(UTC)).astimezone(UTC)
    checked_at = absence_at or run_at
    merged = _merge_observations(observations, run_at)
    report = DiscoveryReport(
        snapshot_id=snapshot_id,
        dry_run=dry_run,
        observations_count=len(merged),
    )

    by_mac: dict[str, HostEntry] = {}
    by_ip: dict[ipaddress.IPv4Address, HostEntry] = {}
    dynamic_by_ip: dict[ipaddress.IPv4Address, HostEntry] = {}
    retired_by_mac: dict[str, HostEntry] = {}
    existing_names: set[tuple[str, str]] = {(h.hostname, h.zone) for h in inventory.hosts}
    fixed_ips: set[ipaddress.IPv4Address] = set()
    subnet = ipaddress.IPv4Network(inventory.network.subnet_cidr)
    lan_host_ids: set[int] = set()

    for host in inventory.hosts:
        if host.status == "retired":
            if host.mac:
                retired_by_mac[host.mac] = host
            continue
        if host.mac:
            by_mac[host.mac] = host
        if host.ip is not None:
            if host.ip in subnet:
                lan_host_ids.add(id(host))
            by_ip[host.ip] = host
            if host.mode in ("static", "reserved"):
                fixed_ips.add(host.ip)
            else:
                dynamic_by_ip[host.ip] = host

    seen_hosts: set[int] = set()

    for obs in merged:
        seen_at = obs.observed_at or run_at
        seen_iso = seen_at.isoformat()
        matched: HostEntry | None = None
        if obs.mac is not None and obs.mac in by_mac:
            matched = by_mac[obs.mac]
        elif obs.ip in by_ip:
            candidate = by_ip[obs.ip]
            # Only match by IP alone if observation has no MAC or existing static host lacks a MAC.
            if obs.mac is None or candidate.mac is None:
                matched = candidate

        if matched is not None and seen_at <= _last_discovery(matched):
            seen_hosts.add(id(matched))
            continue
        previous_holder = dynamic_by_ip.get(obs.ip)
        if (
            previous_holder is not None
            and previous_holder is not matched
            and seen_at <= _last_discovery(previous_holder)
        ):
            seen_hosts.add(id(previous_holder))
            continue

        if matched is None:
            if obs.mac is not None and obs.mac in retired_by_mac:
                retired_host = retired_by_mac[obs.mac]
                report.changes.append(
                    DiscoveryChange(
                        action="retired_seen",
                        hostname=retired_host.hostname,
                        ip=str(obs.ip),
                        mac=obs.mac,
                        detail=(
                            f"Retired device '{retired_host.hostname}' observed via "
                            f"{', '.join(obs.sources)}; left retired."
                        ),
                    )
                )
                continue

            if obs.ip in fixed_ips:
                owner = by_ip[obs.ip]
                report.changes.append(
                    DiscoveryChange(
                        action="ip_conflict",
                        hostname=owner.hostname,
                        ip=str(obs.ip),
                        mac=obs.mac,
                        detail=(
                            f"Observed MAC {obs.mac or 'unknown'} using IP {obs.ip} "
                            f"already assigned to '{owner.hostname}'."
                        ),
                    )
                )
                continue

            if inventory.network.gateway is not None and obs.ip == inventory.network.gateway:
                continue

            if obs.ip in dynamic_by_ip:
                old_dyn = dynamic_by_ip.pop(obs.ip)
                old_dyn.ip = None
                by_ip.pop(obs.ip, None)

            new_name = _make_unique_hostname(
                hint=obs.hostname_hint,
                mac=obs.mac,
                ip=obs.ip,
                existing_names=existing_names,
            )
            room = find_room_for_ip(inventory, obs.ip)
            entry = HostEntry(
                hostname=new_name,
                zone="main",
                ip=obs.ip,
                mac=obs.mac,
                mode="dynamic",
                status="pending",
                room=room,
                last_seen=seen_iso,
                last_discovery_at=seen_iso,
                source="discover",
            )
            inventory.hosts.append(entry)
            seen_hosts.add(id(entry))
            dynamic_by_ip[obs.ip] = entry
            if obs.mac:
                by_mac[obs.mac] = entry
            by_ip[obs.ip] = entry
            report.changes.append(
                DiscoveryChange(
                    action="new_pending",
                    hostname=new_name,
                    ip=str(obs.ip),
                    mac=obs.mac,
                    detail=f"Discovered via {', '.join(obs.sources)}; added as pending.",
                )
            )
            continue

        seen_hosts.add(id(matched))
        matched.last_seen = seen_iso
        matched.last_discovery_at = seen_iso

        if matched.mac is None and obs.mac is not None and obs.mac not in by_mac:
            matched.mac = obs.mac
            by_mac[obs.mac] = matched
            report.changes.append(
                DiscoveryChange(
                    action="enriched_mac",
                    hostname=matched.hostname,
                    ip=str(obs.ip),
                    mac=obs.mac,
                    detail=f"Learned MAC {obs.mac} via {', '.join(obs.sources)}.",
                )
            )

        if matched.status == "offline":
            matched.status = "active"
            report.changes.append(
                DiscoveryChange(
                    action="reactivated",
                    hostname=matched.hostname,
                    ip=str(obs.ip),
                    mac=matched.mac,
                    detail=f"Offline host seen again via {', '.join(obs.sources)} -> active.",
                )
            )
        else:
            report.changes.append(
                DiscoveryChange(
                    action="confirmed",
                    hostname=matched.hostname,
                    ip=str(matched.ip or obs.ip),
                    mac=matched.mac,
                    detail=f"Confirmed ({matched.status}) via {', '.join(obs.sources)}.",
                )
            )

        if matched.ip != obs.ip:
            if matched.mode == "dynamic":
                if obs.ip not in fixed_ips and obs.ip != inventory.network.gateway:
                    if obs.ip in dynamic_by_ip:
                        prev_dyn = dynamic_by_ip.pop(obs.ip)
                        prev_dyn.ip = None
                    if matched.ip is not None:
                        dynamic_by_ip.pop(matched.ip, None)
                        by_ip.pop(matched.ip, None)
                    matched.ip = obs.ip
                    dynamic_by_ip[obs.ip] = matched
                    by_ip[obs.ip] = matched
            else:
                report.changes.append(
                    DiscoveryChange(
                        action="ip_conflict",
                        hostname=matched.hostname,
                        ip=str(obs.ip),
                        mac=matched.mac,
                        detail=(
                            f"Reserved/static IP is {matched.ip}, but device was seen at {obs.ip}."
                        ),
                    )
                )

    if mark_offline and any(obs.ip in subnet for obs in merged):
        for host in inventory.hosts:
            if (
                host.status == "active"
                and id(host) in lan_host_ids
                and id(host) not in seen_hosts
                and checked_at > _last_discovery(host)
            ):
                host.status = "offline"
                host.last_discovery_at = checked_at.isoformat()
                report.changes.append(
                    DiscoveryChange(
                        action="marked_offline",
                        hostname=host.hostname,
                        ip=str(host.ip) if host.ip else None,
                        mac=host.mac,
                        detail="Not observed in leases/ARP/scan; marked offline (kept reserved).",
                    )
                )

    return report


def discover_workspace(
    config: VictorConfig,
    *,
    base_dir: Path,
    snapshot_id: str | None = None,
    scan: bool = False,
    dry_run: bool = False,
    mark_offline: bool = True,
    scanner: ActiveScanner | None = None,
    now: datetime | None = None,
) -> DiscoveryReport:
    """Run multi-source discovery against pulled snapshot + optional scan and save inventory."""
    resolved_id = resolve_snapshot_id(base_dir, config, snapshot_id)
    snapshot_root = base_dir / config.workspace.snapshots_dir / resolved_id
    inv_dir = inventory_dir_path(config, base_dir)
    inventory = load_inventory(inv_dir)

    subnet = ipaddress.IPv4Network(inventory.network.subnet_cidr, strict=False)
    captured_at = _snapshot_capture_time(snapshot_root)
    if captured_at is None:
        observations: list[DiscoveredDevice] = []
        warnings = ["Could not determine snapshot capture time."]
    else:
        observations, warnings = collect_snapshot_observations(
            config, snapshot_root=snapshot_root, subnet=subnet, captured_at=captured_at
        )

    if mark_offline and (warnings or not observations):
        warnings.append(
            "Offline detection skipped because snapshot observations are incomplete or empty."
        )
        mark_offline = False

    if scan:
        scan_fn = scanner or run_nmap_ping_scan
        observations.extend(scan_fn(inventory.network.subnet_cidr))

    report = reconcile_discovery(
        inventory,
        observations,
        snapshot_id=resolved_id,
        dry_run=dry_run,
        mark_offline=mark_offline,
        now=now,
        absence_at=captured_at,
    )
    report.warnings.extend(warnings)

    if not dry_run:
        save_inventory(inventory, inv_dir)

    return report
