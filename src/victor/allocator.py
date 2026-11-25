"""Soft per-room IP block allocator and /23 utilization engine."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from victor.inventory import Inventory, RoomDef, ZoneKind


class AllocationError(ValueError):
    """Raised when an IP or room allocation constraint cannot be satisfied."""


@dataclass(frozen=True)
class RoomUtilization:
    """Computed capacity and occupancy metrics for a single room."""

    room_id: str
    description: str
    start_ip: ipaddress.IPv4Address
    end_ip: ipaddress.IPv4Address
    total_ips: int
    used_ips: int
    free_ips: int
    overflow_hosts: int
    allow_overflow: bool
    default_zone: str

    @property
    def utilization_pct(self) -> float:
        """Return percentage of room IPs currently occupied."""
        if self.total_ips == 0:
            return 0.0
        return (self.used_ips / self.total_ips) * 100.0


@dataclass(frozen=True)
class SubnetSummary:
    """Overall /23 subnet utilization summary."""

    subnet_cidr: str
    usable_ips: int
    dynamic_pool_ips: int
    assigned_host_ips: int
    reserved_infra_ips: int
    free_ips: int
    room_allocated_ips: int


@dataclass(frozen=True)
class AllocationResult:
    """Result of smart next-free-IP assignment."""

    ip: ipaddress.IPv4Address
    room: str | None
    overflow: bool = False
    warning: str | None = None


def occupied_ips(
    inventory: Inventory,
    *,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> set[ipaddress.IPv4Address]:
    """Return every IP address currently unavailable for assignment."""
    taken: set[ipaddress.IPv4Address] = set()
    for net in inventory.network.allowed_host_networks():
        taken.add(net.network_address)
        taken.add(net.broadcast_address)
    if inventory.network.gateway is not None:
        taken.add(inventory.network.gateway)
    taken.update(inventory.network.dns_servers)
    if reserved_ips is not None:
        taken.update(reserved_ips)

    for pool in inventory.network.dhcp.dynamic_pools:
        for ip_int in range(int(pool.start), int(pool.end) + 1):
            taken.add(ipaddress.IPv4Address(ip_int))

    for host in inventory.hosts:
        if host.status != "retired" and host.mode in ("static", "reserved") and host.ip is not None:
            taken.add(host.ip)

    return taken


def find_room_for_ip(inventory: Inventory, ip: ipaddress.IPv4Address) -> str | None:
    """Return the room ID whose soft block contains `ip`, if any."""
    ip_int = int(ip)
    for room_id, room in inventory.rooms.items():
        if int(room.start_ip) <= ip_int <= int(room.end_ip):
            return room_id
    return None


def detect_room_overlaps(inventory: Inventory) -> list[tuple[str, str, str]]:
    """Return pairwise `(room_a, room_b, overlap_range)` tuples for overlapping rooms."""
    overlaps: list[tuple[str, str, str]] = []
    ordered = sorted(inventory.rooms.items(), key=lambda item: int(item[1].start_ip))
    for i, (id_a, room_a) in enumerate(ordered):
        for id_b, room_b in ordered[i + 1 :]:
            if int(room_a.start_ip) <= int(room_b.end_ip) and int(room_b.start_ip) <= int(
                room_a.end_ip
            ):
                start = ipaddress.IPv4Address(max(int(room_a.start_ip), int(room_b.start_ip)))
                end = ipaddress.IPv4Address(min(int(room_a.end_ip), int(room_b.end_ip)))
                overlaps.append((id_a, id_b, f"{start}-{end}"))
    return overlaps


def compute_room_utilization(
    inventory: Inventory,
    *,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> list[RoomUtilization]:
    """Compute per-room capacity, used, free, and overflow counts."""
    taken = occupied_ips(inventory, reserved_ips=reserved_ips)
    stats: list[RoomUtilization] = []
    ordered = sorted(inventory.rooms.items(), key=lambda item: (int(item[1].start_ip), item[0]))

    for room_id, room in ordered:
        start_i = int(room.start_ip)
        end_i = int(room.end_ip)
        total = end_i - start_i + 1
        used = sum(
            1 for ip_int in range(start_i, end_i + 1) if ipaddress.IPv4Address(ip_int) in taken
        )
        overflow = sum(
            1
            for h in inventory.hosts
            if h.status != "retired"
            and h.room == room_id
            and h.ip is not None
            and not (start_i <= int(h.ip) <= end_i)
        )
        stats.append(
            RoomUtilization(
                room_id=room_id,
                description=room.description,
                start_ip=room.start_ip,
                end_ip=room.end_ip,
                total_ips=total,
                used_ips=used,
                free_ips=max(0, total - used),
                overflow_hosts=overflow,
                allow_overflow=room.allow_overflow,
                default_zone=room.default_zone,
            )
        )
    return stats


def compute_subnet_summary(
    inventory: Inventory,
    *,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> SubnetSummary:
    """Compute overall `/23` IP address accounting."""
    subnet = ipaddress.IPv4Network(inventory.network.subnet_cidr, strict=False)
    usable = max(0, subnet.num_addresses - 2)
    taken = occupied_ips(inventory, reserved_ips=reserved_ips)

    pool_ips: set[ipaddress.IPv4Address] = set()
    for pool in inventory.network.dhcp.dynamic_pools:
        for ip_int in range(int(pool.start), int(pool.end) + 1):
            addr = ipaddress.IPv4Address(ip_int)
            if addr in subnet:
                pool_ips.add(addr)

    host_ips = {
        h.ip
        for h in inventory.hosts
        if h.status != "retired" and h.ip is not None and h.ip in subnet
    }
    infra_ips: set[ipaddress.IPv4Address] = set()
    if inventory.network.gateway is not None and inventory.network.gateway in subnet:
        infra_ips.add(inventory.network.gateway)
    infra_ips.update(ip for ip in inventory.network.dns_servers if ip in subnet)
    if reserved_ips is not None:
        infra_ips.update(ip for ip in reserved_ips if ip in subnet)
    infra_only = infra_ips - host_ips - pool_ips

    room_ips: set[ipaddress.IPv4Address] = set()
    for room in inventory.rooms.values():
        for ip_int in range(int(room.start_ip), int(room.end_ip) + 1):
            addr = ipaddress.IPv4Address(ip_int)
            if addr in subnet:
                room_ips.add(addr)

    usable_taken = len(
        {ip for ip in taken if ip in subnet} - {subnet.network_address, subnet.broadcast_address}
    )
    return SubnetSummary(
        subnet_cidr=inventory.network.subnet_cidr,
        usable_ips=usable,
        dynamic_pool_ips=len(pool_ips),
        assigned_host_ips=len(host_ips),
        reserved_infra_ips=len(infra_only),
        free_ips=max(0, usable - usable_taken),
        room_allocated_ips=len(room_ips),
    )


def _find_free_in_networks(
    networks: list[ipaddress.IPv4Network],
    *,
    taken: set[ipaddress.IPv4Address],
    room_claimed: set[int],
) -> ipaddress.IPv4Address | None:
    for prefer_unclaimed in (True, False):
        for net in networks:
            first_usable = int(net.network_address) + 1
            last_usable = int(net.broadcast_address) - 1
            for ip_int in range(first_usable, last_usable + 1):
                if prefer_unclaimed and ip_int in room_claimed:
                    continue
                candidate = ipaddress.IPv4Address(ip_int)
                if candidate not in taken:
                    return candidate
    return None


def suggest_next_ip(
    inventory: Inventory,
    *,
    room_id: str | None = None,
    zone: ZoneKind | None = None,
    allow_overflow: bool | None = None,
    reserved_ips: Iterable[ipaddress.IPv4Address] | None = None,
) -> AllocationResult:
    """Pick the next available IP inside `room_id`, or zone subnet space if outside rooms."""
    taken = occupied_ips(inventory, reserved_ips=reserved_ips)

    room_claimed: set[int] = set()
    for r in inventory.rooms.values():
        room_claimed.update(range(int(r.start_ip), int(r.end_ip) + 1))

    target_zone = zone or (
        inventory.rooms[room_id].default_zone
        if room_id is not None and room_id in inventory.rooms
        else "main"
    )
    target_nets = inventory.network.networks_for_zone(target_zone)
    nets_label = ", ".join(str(net) for net in target_nets)

    if room_id is not None:
        if room_id not in inventory.rooms:
            raise AllocationError(f"Unknown room '{room_id}'.")
        room = inventory.rooms[room_id]
        for ip_int in range(int(room.start_ip), int(room.end_ip) + 1):
            candidate = ipaddress.IPv4Address(ip_int)
            if candidate not in taken:
                return AllocationResult(ip=candidate, room=room_id, overflow=False)

        can_overflow = room.allow_overflow if allow_overflow is None else allow_overflow
        if not can_overflow:
            raise AllocationError(
                f"Room '{room_id}' ({room.start_ip}-{room.end_ip}) is full "
                "and overflow is disabled."
            )

        # Prefer unallocated subnet space outside other rooms first, then any free usable IP.
        free_ip = _find_free_in_networks(target_nets, taken=taken, room_claimed=room_claimed)
        if free_ip is not None:
            return AllocationResult(
                ip=free_ip,
                room=room_id,
                overflow=True,
                warning=(
                    f"Room '{room_id}' ({room.start_ip}-{room.end_ip}) is full; "
                    f"overflowed to {free_ip}."
                ),
            )
        raise AllocationError(f"No free IP addresses left in {nets_label}.")

    free_ip = _find_free_in_networks(target_nets, taken=taken, room_claimed=room_claimed)
    if free_ip is not None:
        return AllocationResult(ip=free_ip, room=None, overflow=False)
    raise AllocationError(f"No free IP addresses left in {nets_label}.")


def add_room(
    inventory: Inventory,
    *,
    room_id: str,
    start_ip: ipaddress.IPv4Address,
    end_ip: ipaddress.IPv4Address,
    description: str = "",
    allow_overflow: bool = True,
    default_zone: str = "main",
) -> None:
    """Add a new room block after checking subnet bounds, zone validity, and overlaps."""
    clean_id = room_id.strip().lower()
    if clean_id in inventory.rooms:
        raise AllocationError(f"Room '{clean_id}' already exists.")

    allowed_nets = inventory.network.allowed_host_networks()
    if not any(start_ip in net and end_ip in net for net in allowed_nets):
        allowed_str = ", ".join(str(n) for n in allowed_nets)
        raise AllocationError(
            f"Room range {start_ip}-{end_ip} lies outside configured subnet(s) {allowed_str}."
        )
    if int(start_ip) > int(end_ip):
        raise AllocationError(f"start_ip {start_ip} must be <= end_ip {end_ip}.")

    clean_zone = default_zone.strip().lower().rstrip(".")
    known_zones = inventory.network.known_zone_keys()
    if clean_zone not in known_zones:
        raise AllocationError(
            f"Unknown zone '{default_zone}'. Configured zones: {', '.join(sorted(known_zones))}."
        )

    for other_id, other in inventory.rooms.items():
        if int(start_ip) <= int(other.end_ip) and int(other.start_ip) <= int(end_ip):
            raise AllocationError(
                f"Room '{clean_id}' ({start_ip}-{end_ip}) overlaps existing room "
                f"'{other_id}' ({other.start_ip}-{other.end_ip})."
            )

    inventory.rooms[clean_id] = RoomDef(
        description=description,
        start_ip=start_ip,
        end_ip=end_ip,
        allow_overflow=allow_overflow,
        default_zone=clean_zone,
    )


def resize_room(
    inventory: Inventory,
    *,
    room_id: str,
    start_ip: ipaddress.IPv4Address,
    end_ip: ipaddress.IPv4Address,
) -> list[str]:
    """Resize an existing room block and return warnings for any overflowed hosts."""
    clean_id = room_id.strip().lower()
    if clean_id not in inventory.rooms:
        raise AllocationError(f"Unknown room '{clean_id}'.")

    allowed_nets = inventory.network.allowed_host_networks()
    if not any(start_ip in net and end_ip in net for net in allowed_nets):
        allowed_str = ", ".join(str(n) for n in allowed_nets)
        raise AllocationError(
            f"Room range {start_ip}-{end_ip} lies outside configured subnet(s) {allowed_str}."
        )
    if int(start_ip) > int(end_ip):
        raise AllocationError(f"start_ip {start_ip} must be <= end_ip {end_ip}.")

    for other_id, other in inventory.rooms.items():
        if other_id == clean_id:
            continue
        if int(start_ip) <= int(other.end_ip) and int(other.start_ip) <= int(end_ip):
            raise AllocationError(
                f"New range {start_ip}-{end_ip} overlaps room "
                f"'{other_id}' ({other.start_ip}-{other.end_ip})."
            )

    existing = inventory.rooms[clean_id]
    inventory.rooms[clean_id] = RoomDef(
        description=existing.description,
        start_ip=start_ip,
        end_ip=end_ip,
        allow_overflow=existing.allow_overflow,
        default_zone=existing.default_zone,
    )

    warnings: list[str] = []
    for host in inventory.hosts:
        if (
            host.status != "retired"
            and host.room == clean_id
            and host.ip is not None
            and not (int(start_ip) <= int(host.ip) <= int(end_ip))
        ):
            warnings.append(f"Host '{host.hostname}' ({host.ip}) now overflows room '{clean_id}'.")
    return warnings
