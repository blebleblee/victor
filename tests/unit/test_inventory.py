"""Unit tests for YAML inventory schema, /23 room allocator, and host lifecycle."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from victor.allocator import (
    AllocationError,
    add_room,
    compute_room_utilization,
    compute_subnet_summary,
    detect_room_overlaps,
    resize_room,
    suggest_next_ip,
)
from victor.hosts import (
    HostOperationError,
    add_host,
    assign_host,
    promote_host,
    retire_host,
)
from victor.inventory import (
    DhcpServiceSettings,
    DnssecPolicyConfig,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    RoomDef,
    ZoneExtraRecord,
    ZoneSettings,
    load_inventory,
    save_inventory,
    validate_inventory_policies,
)


def _sample_inventory() -> Inventory:
    return Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            dns_servers=[ipaddress.IPv4Address("192.168.0.2")],
            dhcp=DhcpServiceSettings(
                dynamic_pools=[
                    DynamicPoolDef(
                        start=ipaddress.IPv4Address("192.168.1.100"),
                        end=ipaddress.IPv4Address("192.168.1.200"),
                    )
                ]
            ),
        ),
        rooms={
            "office": RoomDef(
                description="Office desk devices",
                start_ip=ipaddress.IPv4Address("192.168.0.20"),
                end_ip=ipaddress.IPv4Address("192.168.0.22"),
                allow_overflow=True,
                default_zone="main",
            ),
            "lab": RoomDef(
                description="Homelab rack",
                start_ip=ipaddress.IPv4Address("192.168.0.50"),
                end_ip=ipaddress.IPv4Address("192.168.0.51"),
                allow_overflow=False,
                default_zone="lab",
            ),
        },
        hosts=[
            HostEntry(
                hostname="workstation",
                zone="main",
                ip=ipaddress.IPv4Address("192.168.0.20"),
                mac="aa:bb:cc:dd:ee:01",
                mode="reserved",
                status="active",
                room="office",
            ),
        ],
    )


def test_save_and_load_inventory_roundtrip(tmp_path: Path) -> None:
    inv = _sample_inventory()
    save_inventory(inv, tmp_path)
    assert (tmp_path / "network.yaml").is_file()
    assert (tmp_path / "rooms.yaml").is_file()
    assert (tmp_path / "hosts.yaml").is_file()

    reloaded = load_inventory(tmp_path)
    assert reloaded.network.subnet_cidr == "192.168.0.0/23"
    assert reloaded.rooms["office"].start_ip == ipaddress.IPv4Address("192.168.0.20")
    assert reloaded.hosts[0].mac == "aa:bb:cc:dd:ee:01"


def test_inventory_rejects_duplicate_ip_mac_and_hostname() -> None:
    inv = _sample_inventory()
    with pytest.raises(ValueError, match="Duplicate IP"):
        Inventory(
            network=inv.network,
            rooms=inv.rooms,
            hosts=[
                inv.hosts[0],
                HostEntry(
                    hostname="dup-ip",
                    ip=ipaddress.IPv4Address("192.168.0.20"),
                    mac="aa:bb:cc:dd:ee:02",
                ),
            ],
        )

    with pytest.raises(ValueError, match="Duplicate MAC"):
        Inventory(
            network=inv.network,
            rooms=inv.rooms,
            hosts=[
                inv.hosts[0],
                HostEntry(
                    hostname="dup-mac",
                    ip=ipaddress.IPv4Address("192.168.0.21"),
                    mac="AA-BB-CC-DD-EE-01",
                ),
            ],
        )


def test_room_allocator_next_ip_overflow_and_no_overflow() -> None:
    inv = _sample_inventory()
    # Office has .20 (used), .21, .22
    r1 = add_host(inv, hostname="dock", mac="aa:bb:cc:dd:ee:02", room="office")
    assert r1.host.ip == ipaddress.IPv4Address("192.168.0.21")
    assert r1.overflow is False

    r2 = add_host(inv, hostname="printer", mac="aa:bb:cc:dd:ee:03", room="office")
    assert r2.host.ip == ipaddress.IPv4Address("192.168.0.22")
    assert r2.overflow is False

    # Now office is full -> overflows into unclaimed /23 space (skipping .1/.2 and lab .50-.51)
    r3 = add_host(inv, hostname="scanner", mac="aa:bb:cc:dd:ee:04", room="office")
    assert r3.overflow is True
    assert r3.host.ip == ipaddress.IPv4Address("192.168.0.3")
    assert r3.warnings

    # Lab allows no overflow: .50 and .51 succeed, third fails.
    add_host(inv, hostname="node1", mac="aa:bb:cc:dd:ee:10", room="lab")
    add_host(inv, hostname="node2", mac="aa:bb:cc:dd:ee:11", room="lab")
    with pytest.raises(AllocationError, match="overflow is disabled"):
        suggest_next_ip(inv, room_id="lab")


def test_room_overlap_and_resize_warnings() -> None:
    inv = _sample_inventory()
    with pytest.raises(AllocationError, match="overlaps"):
        add_room(
            inv,
            room_id="bad",
            start_ip=ipaddress.IPv4Address("192.168.0.21"),
            end_ip=ipaddress.IPv4Address("192.168.0.30"),
        )

    # Shrinking office to .21-.22 makes .20 overflow
    warnings = resize_room(
        inv,
        room_id="office",
        start_ip=ipaddress.IPv4Address("192.168.0.21"),
        end_ip=ipaddress.IPv4Address("192.168.0.22"),
    )
    assert any("workstation" in w for w in warnings)
    assert detect_room_overlaps(inv) == []

    stats = {s.room_id: s for s in compute_room_utilization(inv)}
    assert stats["office"].overflow_hosts == 1

    summary = compute_subnet_summary(inv)
    assert summary.usable_ips == 510
    assert summary.dynamic_pool_ips == 101

    issues = validate_inventory_policies(inv)
    assert any(i.code == "host.room_overflow" for i in issues)


def test_host_promote_assign_and_retire_lifecycle() -> None:
    inv = _sample_inventory()
    # Add pending dynamic host sitting inside dynamic pool
    pending = add_host(
        inv,
        hostname="tablet",
        mac="aa:bb:cc:dd:ee:55",
        ip=ipaddress.IPv4Address("192.168.1.120"),
        mode="dynamic",
        status="pending",
    )
    assert pending.host.status == "pending"

    # Promoting to reserved in office moves IP out of dynamic pool into office block (.21)
    promoted = promote_host(inv, hostname="tablet", room="office", mode="reserved")
    assert promoted.host.status == "active"
    assert promoted.host.ip == ipaddress.IPv4Address("192.168.0.21")

    # Retiring releases .21 for reuse without deleting the host record
    retired = retire_host(inv, hostname="tablet")
    assert retired.status == "retired"
    assert retired.ip is None
    assert any(h.hostname == "tablet" and h.status == "retired" for h in inv.hosts)

    # Next assignment in office reuses .21
    reused = assign_host(inv, hostname="workstation", room="office", auto_ip=True)
    assert reused.host.ip == ipaddress.IPv4Address("192.168.0.21")

    # Reject pool overlap on explicit assign
    with pytest.raises(HostOperationError, match="dynamic DHCP pool"):
        assign_host(
            inv,
            hostname="workstation",
            ip=ipaddress.IPv4Address("192.168.1.150"),
        )


def test_zone_validation_network_bounds_and_dynamic_ip_reclaim() -> None:
    inv = _sample_inventory()
    with pytest.raises(ValueError, match="unknown zone 'typo'"):
        Inventory(
            network=inv.network,
            rooms=inv.rooms,
            hosts=[
                HostEntry(hostname="badzone", zone="typo", ip=ipaddress.IPv4Address("192.168.0.30"))
            ],
        )

    with pytest.raises(HostOperationError, match="Unknown zone 'typo'"):
        add_host(inv, hostname="badhost", zone="typo", ip=ipaddress.IPv4Address("192.168.0.30"))

    with pytest.raises(ValueError, match="network or broadcast"):
        Inventory(
            network=inv.network,
            rooms=inv.rooms,
            hosts=[HostEntry(hostname="netip", ip=ipaddress.IPv4Address("192.168.0.0"))],
        )

    # Adding a reserved host onto an IP held by a dynamic host reclaims the IP cleanly.
    add_host(
        inv,
        hostname="ephemeral",
        ip=ipaddress.IPv4Address("192.168.0.60"),
        mac="aa:bb:cc:dd:ee:60",
        mode="dynamic",
        status="active",
    )
    res = add_host(
        inv,
        hostname="fixed-srv",
        ip=ipaddress.IPv4Address("192.168.0.60"),
        mac="aa:bb:cc:dd:ee:61",
        mode="reserved",
    )
    assert any("Reassigned IP 192.168.0.60" in w for w in res.warnings)
    dyn = next(h for h in inv.hosts if h.hostname == "ephemeral")
    assert dyn.ip is None


def test_inventory_rejects_unsafe_freeform_config_strings() -> None:
    with pytest.raises(ValueError, match="unsafe config token"):
        ZoneExtraRecord(owner="bad owner;", rtype="A", rdata="192.168.0.5")

    with pytest.raises(ValueError, match="newlines"):
        ZoneExtraRecord(owner="txt1", rtype="TXT", rdata='"hello"\nevil IN A 1.2.3.4')

    with pytest.raises(ValueError, match="Unclosed"):
        DnssecPolicyConfig(statements=["keys {", "ksk lifetime unlimited;"])

    with pytest.raises(ValueError, match="unsafe config token"):
        ZoneSettings(name="home.arpa", nameservers=["ns1.home.arpa.; evil"])

    with pytest.raises(ValueError, match="unsafe config token"):
        DhcpServiceSettings(ddns_key_name='bad"; key')

    # Classless RFC 2317 reverse record owners containing `/` remain valid.
    rec = ZoneExtraRecord(owner="0/26", rtype="NS", rdata="ns1.branch.example.")
    assert rec.owner == "0/26"


def test_extra_zone_allocation_rooms_and_reserved_server_ips() -> None:
    from victor.config import HypervisorZoneConfig

    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            extra_zones=[
                HypervisorZoneConfig(
                    domain="vmhost.lab.home.arpa",
                    subnets=["192.168.50.0/24"],
                    ddns_enabled=False,
                )
            ],
        ),
        rooms={},
        hosts=[],
    )

    # Extra-zone room preserves its default_zone and subnet bounds.
    add_room(
        inv,
        room_id="vm-pool",
        start_ip=ipaddress.IPv4Address("192.168.50.10"),
        end_ip=ipaddress.IPv4Address("192.168.50.20"),
        default_zone="vmhost.lab.home.arpa",
    )
    assert inv.rooms["vm-pool"].default_zone == "vmhost.lab.home.arpa"

    with pytest.raises(AllocationError, match="Unknown zone"):
        add_room(
            inv,
            room_id="bad-zone-room",
            start_ip=ipaddress.IPv4Address("192.168.0.30"),
            end_ip=ipaddress.IPv4Address("192.168.0.40"),
            default_zone="nonexistent.arpa",
        )

    # Host added to extra zone without explicit IP allocates from 192.168.50.0/24, not main LAN.
    vm1 = add_host(
        inv,
        hostname="vm1",
        zone="vmhost.lab.home.arpa",
        mode="static",
    )
    assert vm1.host.ip == ipaddress.IPv4Address("192.168.50.1")

    # Reserved server IPs from victor.yaml are skipped even when dns_servers is empty.
    lan_host = add_host(
        inv,
        hostname="workstation",
        zone="main",
        mode="static",
        reserved_ips=[ipaddress.IPv4Address("192.168.0.2"), ipaddress.IPv4Address("192.168.0.3")],
    )
    assert lan_host.host.ip == ipaddress.IPv4Address("192.168.0.4")

    summary = compute_subnet_summary(inv, reserved_ips=[ipaddress.IPv4Address("192.168.0.2")])
    assert summary.assigned_host_ips == 1  # vm1 in 192.168.50/24 does not reduce 192.168.0/23 count


def test_failed_host_edits_preserve_inventory() -> None:
    inventory = Inventory(
        network=NetworkInventory(subnet_cidr="192.168.0.0/23"),
        hosts=[
            HostEntry(hostname="pending", mode="dynamic", status="pending"),
            HostEntry(
                hostname="claimed",
                mode="dynamic",
                ip=ipaddress.IPv4Address("192.168.0.42"),
                status="active",
            ),
        ],
    )
    original = inventory.model_copy(deep=True)
    with pytest.raises(HostOperationError):
        assign_host(
            inventory,
            hostname="pending",
            description="new",
            ip=ipaddress.IPv4Address("10.0.0.3"),
        )
    assert inventory == original

    with pytest.raises(HostOperationError):
        promote_host(
            inventory,
            hostname="pending",
            ip=ipaddress.IPv4Address("192.168.0.42"),
        )
    assert inventory == original

    with pytest.raises(HostOperationError):
        promote_host(
            inventory,
            hostname="pending",
            mode="static",
            ip=ipaddress.IPv4Address("10.0.0.3"),
        )
    assert inventory == original


def test_dhcp_disabled_hosts_are_retired_and_skip_address_checks() -> None:
    inv = _sample_inventory()
    off = HostEntry(
        hostname="workstation-off",
        ip=ipaddress.IPv4Address("192.168.0.20"),
        mac="aa:bb:cc:dd:ee:01",
        status="retired",
        dhcp_disabled="OFF-20261216",
    )
    # Same address and MAC as the active host: allowed for a switched-off reservation.
    Inventory(network=inv.network, rooms=inv.rooms, hosts=[inv.hosts[0], off])
    with pytest.raises(ValueError, match="must be 'retired'"):
        HostEntry(hostname="x", mac="aa:bb:cc:dd:ee:09", dhcp_disabled="OFF")
    with pytest.raises(ValueError, match="no MAC"):
        HostEntry(hostname="x", status="retired", dhcp_disabled="OFF")
    with pytest.raises(ValueError, match="without whitespace"):
        HostEntry(hostname="x", mac="aa:bb:cc:dd:ee:09", status="retired", dhcp_disabled="O FF")


def test_retire_refuses_switched_off_host_and_hash_sees_the_tag() -> None:
    from victor.build import compute_build_input_hashes
    from victor.config import VictorConfig

    inv = _sample_inventory()
    off = HostEntry(
        hostname="oldtv",
        mac="aa:bb:cc:dd:ee:05",
        mode="dynamic",
        status="retired",
        dhcp_disabled="OFF",
        dhcp_statements=["always-broadcast on"],
    )
    full = Inventory(network=inv.network, rooms=inv.rooms, hosts=[inv.hosts[0], off])
    with pytest.raises(HostOperationError, match="switched-off"):
        retire_host(full, hostname="oldtv")
    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.0/23"},
            "servers": {"primary": {"role": "primary", "host": "192.168.0.2"}},
        }
    )
    base = compute_build_input_hashes(cfg, inv)[1]
    with_off = compute_build_input_hashes(cfg, full)[1]
    retagged = full.model_copy(
        update={"hosts": [inv.hosts[0], off.model_copy(update={"dhcp_disabled": "GONE"})]}
    )
    assert len({base, with_off, compute_build_input_hashes(cfg, retagged)[1]}) == 3
