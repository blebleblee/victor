"""Host inventory lifecycle operations (add, assign, promote, retire)."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from victor.allocator import find_room_for_ip, suggest_next_ip
from victor.inventory import HostEntry, HostMode, HostStatus, Inventory, ZoneKind


class HostOperationError(ValueError):
    """Raised when a host mutation violates inventory constraints."""


@dataclass(frozen=True)
class HostMutationResult:
    """Outcome of creating or mutating a host in the inventory."""

    host: HostEntry
    overflow: bool = False
    warnings: tuple[str, ...] = ()


def find_host(
    inventory: Inventory,
    hostname: str,
    *,
    zone: ZoneKind | None = None,
) -> HostEntry:
    """Locate a single host by hostname (optionally disambiguated by zone)."""
    clean = hostname.strip().lower()
    matches = [
        h for h in inventory.hosts if h.hostname == clean and (zone is None or h.zone == zone)
    ]
    if not matches:
        scope = f" in zone '{zone}'" if zone else ""
        raise HostOperationError(f"Host '{clean}'{scope} not found in inventory.")
    if len(matches) > 1:
        zones = ", ".join(h.zone for h in matches)
        raise HostOperationError(
            f"Host '{clean}' exists in multiple zones ({zones}); specify --zone."
        )
    return matches[0]


def _validate_candidate_ip(
    inventory: Inventory,
    ip: ipaddress.IPv4Address,
    *,
    mode: HostMode = "reserved",
    exclude_host: HostEntry | None = None,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> list[str]:
    allowed_nets = inventory.network.allowed_host_networks()
    matched_net = next((net for net in allowed_nets if ip in net), None)
    if matched_net is None:
        allowed_str = ", ".join(str(n) for n in allowed_nets)
        raise HostOperationError(f"IP {ip} lies outside subnet(s) {allowed_str}.")

    if ip == matched_net.network_address or ip == matched_net.broadcast_address:
        raise HostOperationError(f"IP {ip} is a network/broadcast address.")

    warnings: list[str] = []
    if mode in ("static", "reserved"):
        for pool in inventory.network.dhcp.dynamic_pools:
            if int(pool.start) <= int(ip) <= int(pool.end):
                raise HostOperationError(
                    f"IP {ip} overlaps dynamic DHCP pool {pool.start}-{pool.end}."
                )

    for other in inventory.hosts:
        if other is exclude_host or other.status == "retired":
            continue
        if other.ip == ip:
            if other.mode == "dynamic" and mode in ("static", "reserved"):
                warnings.append(f"Reassigned IP {ip} from dynamic host '{other.hostname}'.")
                continue
            raise HostOperationError(
                f"IP {ip} is already assigned to '{other.hostname}' ({other.zone})."
            )

    reserved_set = set(reserved_ips or ())
    if inventory.network.gateway == ip or ip in inventory.network.dns_servers or ip in reserved_set:
        warnings.append(f"IP {ip} matches configured gateway/DNS/server address.")

    return warnings


def _release_dynamic_ip_holders(
    inventory: Inventory,
    ip: ipaddress.IPv4Address,
    *,
    mode: HostMode,
    exclude_host: HostEntry | None = None,
) -> None:
    if mode not in ("static", "reserved"):
        return
    for other in inventory.hosts:
        if other is exclude_host or other.status == "retired":
            continue
        if other.mode == "dynamic" and other.ip == ip:
            other.ip = None


def _validate_host_zone(inventory: Inventory, zone: str) -> str:
    clean = zone.strip().lower().rstrip(".")
    valid = inventory.network.known_zone_keys()
    if clean not in valid:
        raise HostOperationError(
            f"Unknown zone '{zone}'. Configured zones: {', '.join(sorted(valid))}."
        )
    return clean


def add_host(
    inventory: Inventory,
    *,
    hostname: str,
    zone: ZoneKind | None = None,
    ip: ipaddress.IPv4Address | None = None,
    mac: str | None = None,
    room: str | None = None,
    mode: HostMode = "reserved",
    status: HostStatus = "active",
    description: str = "",
    aliases: list[str] | None = None,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> HostMutationResult:
    """Add a new host to the inventory, auto-allocating an IP if needed."""
    clean_room = room.strip().lower() if room else None
    if clean_room is not None and clean_room not in inventory.rooms:
        raise HostOperationError(f"Unknown room '{clean_room}'.")

    effective_zone: ZoneKind = _validate_host_zone(
        inventory,
        zone or (inventory.rooms[clean_room].default_zone if clean_room is not None else "main"),
    )
    warnings: list[str] = []
    overflow = False
    assigned_ip = ip

    if assigned_ip is not None:
        warnings.extend(
            _validate_candidate_ip(inventory, assigned_ip, mode=mode, reserved_ips=reserved_ips)
        )
        if clean_room is not None:
            r = inventory.rooms[clean_room]
            if not (int(r.start_ip) <= int(assigned_ip) <= int(r.end_ip)):
                overflow = True
                warnings.append(
                    f"IP {assigned_ip} overflows room '{clean_room}' ({r.start_ip}-{r.end_ip})."
                )
        else:
            clean_room = find_room_for_ip(inventory, assigned_ip)
    elif mode in ("static", "reserved") and status != "pending":
        alloc = suggest_next_ip(
            inventory,
            room_id=clean_room,
            zone=effective_zone,
            reserved_ips=reserved_ips,
        )
        assigned_ip = alloc.ip
        overflow = alloc.overflow
        if alloc.warning:
            warnings.append(alloc.warning)

    entry = HostEntry(
        hostname=hostname,
        zone=effective_zone,
        ip=assigned_ip,
        mac=mac,
        mode=mode,
        status=status,
        room=clean_room,
        aliases=aliases or [],
        description=description,
        source="manual",
    )

    for other in inventory.hosts:
        if other.hostname == entry.hostname and other.zone == entry.zone:
            raise HostOperationError(
                f"Host '{entry.hostname}' already exists in zone '{entry.zone}'."
            )
        if entry.mac is not None and other.status != "retired" and other.mac == entry.mac:
            raise HostOperationError(f"MAC {entry.mac} is already assigned to '{other.hostname}'.")

    inventory.hosts.append(entry)
    if assigned_ip is not None:
        _release_dynamic_ip_holders(inventory, assigned_ip, mode=mode, exclude_host=entry)
    return HostMutationResult(host=entry, overflow=overflow, warnings=tuple(warnings))


def assign_host(
    inventory: Inventory,
    *,
    hostname: str,
    zone: ZoneKind | None = None,
    room: str | None = None,
    ip: ipaddress.IPv4Address | None = None,
    auto_ip: bool = False,
    mac: str | None = None,
    mode: HostMode | None = None,
    description: str | None = None,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> HostMutationResult:
    """Update room, IP, MAC, or mode for an existing host."""
    host = find_host(inventory, hostname, zone=zone)
    if host.status == "retired":
        raise HostOperationError(f"Cannot assign changes to retired host '{host.hostname}'.")

    original = host
    host = original.model_copy()
    warnings: list[str] = []
    overflow = False

    if room is not None:
        clean_room = room.strip().lower()
        if clean_room not in inventory.rooms:
            raise HostOperationError(f"Unknown room '{clean_room}'.")
        host.room = clean_room

    if mac is not None:
        temp = HostEntry(hostname=host.hostname, zone=host.zone, mac=mac, mode="dynamic")
        for other in inventory.hosts:
            if other is not original and other.status != "retired" and other.mac == temp.mac:
                raise HostOperationError(
                    f"MAC {temp.mac} is already assigned to '{other.hostname}'."
                )
        host.mac = temp.mac

    if mode is not None:
        host.mode = mode

    if description is not None:
        host.description = description

    if ip is not None:
        warnings.extend(
            _validate_candidate_ip(
                inventory, ip, mode=host.mode, exclude_host=original, reserved_ips=reserved_ips
            )
        )
        host.ip = ip
    elif auto_ip:
        allocation_inventory = inventory.model_copy(
            update={"hosts": [host if entry is original else entry for entry in inventory.hosts]}
        )
        alloc = suggest_next_ip(
            allocation_inventory,
            room_id=host.room,
            zone=host.zone,
            reserved_ips=reserved_ips,
        )
        host.ip = alloc.ip
        overflow = alloc.overflow
        if alloc.warning:
            warnings.append(alloc.warning)

    if host.room is not None and host.ip is not None:
        r = inventory.rooms[host.room]
        if not (int(r.start_ip) <= int(host.ip) <= int(r.end_ip)):
            overflow = True
            msg = f"IP {host.ip} overflows room '{host.room}' ({r.start_ip}-{r.end_ip})."
            if msg not in warnings:
                warnings.append(msg)
    elif host.room is None and host.ip is not None:
        host.room = find_room_for_ip(inventory, host.ip)

    if host.mode == "reserved" and host.status == "active" and host.mac is None:
        raise HostOperationError(f"Active reserved host '{host.hostname}' requires a MAC address.")

    if ip is not None:
        _release_dynamic_ip_holders(inventory, ip, mode=host.mode, exclude_host=original)
    original.room = host.room
    original.mac = host.mac
    original.mode = host.mode
    original.description = host.description
    original.ip = host.ip
    return HostMutationResult(host=original, overflow=overflow, warnings=tuple(warnings))


def promote_host(
    inventory: Inventory,
    *,
    hostname: str,
    zone: ZoneKind | None = None,
    room: str | None = None,
    ip: ipaddress.IPv4Address | None = None,
    mode: HostMode = "reserved",
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> HostMutationResult:
    """Promote a `pending` (or `offline`) host to `active`, allocating an IP if needed."""
    host = find_host(inventory, hostname, zone=zone)
    if host.status == "retired":
        raise HostOperationError(f"Cannot promote retired host '{host.hostname}'.")

    target_room = room.strip().lower() if room else host.room
    if target_room is not None and target_room not in inventory.rooms:
        raise HostOperationError(f"Unknown room '{target_room}'.")

    if mode == "reserved" and host.mac is None:
        raise HostOperationError(f"Active reserved host '{host.hostname}' requires a MAC address.")

    need_auto_ip = ip is None and (
        host.ip is None or (room is not None and target_room != host.room)
    )
    if ip is None and host.ip is not None and not need_auto_ip and mode in ("static", "reserved"):
        # Re-allocate if a pending/dynamic host currently holds an IP inside a dynamic pool.
        for pool in inventory.network.dhcp.dynamic_pools:
            if int(pool.start) <= int(host.ip) <= int(pool.end):
                need_auto_ip = True
                break

    result = assign_host(
        inventory,
        hostname=host.hostname,
        zone=host.zone,
        room=target_room,
        ip=ip,
        auto_ip=need_auto_ip,
        mode=mode,
        reserved_ips=reserved_ips,
    )
    host.status = "active"
    return result


def retire_host(
    inventory: Inventory,
    *,
    hostname: str,
    zone: ZoneKind | None = None,
    release_ip: bool = True,
) -> HostEntry:
    """Mark a host `retired` (never deleting the record) and optionally release its IP."""
    host = find_host(inventory, hostname, zone=zone)
    if host.dhcp_disabled is not None:
        raise HostOperationError(
            f"Host '{host.hostname}' is a switched-off DHCP reservation (dhcp_disabled): "
            "already retired; its address stays on the commented line."
        )
    host.status = "retired"
    if release_ip:
        host.ip = None
    return host
