"""Unit tests for multi-source LAN discovery and reconciliation."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from pathlib import Path

import pytest

from victor.config import HypervisorZoneConfig, VictorConfig
from victor.discovery import (
    DiscoveredDevice,
    discover_workspace,
    parse_ip_neigh_json,
    parse_ip_neigh_text,
    parse_nmap_xml,
    reconcile_discovery,
)
from victor.inventory import (
    DhcpServiceSettings,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    RoomDef,
    load_inventory,
    save_inventory,
)


def _sample_inventory() -> Inventory:
    return Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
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
                start_ip=ipaddress.IPv4Address("192.168.0.20"),
                end_ip=ipaddress.IPv4Address("192.168.0.40"),
            )
        },
        hosts=[
            HostEntry(
                hostname="nas",
                ip=ipaddress.IPv4Address("192.168.0.10"),
                mac="aa:bb:cc:dd:ee:10",
                mode="reserved",
                status="active",
            ),
            HostEntry(
                hostname="workstation",
                ip=ipaddress.IPv4Address("192.168.0.20"),
                mac="aa:bb:cc:dd:ee:20",
                mode="reserved",
                status="offline",
                room="office",
            ),
            HostEntry(
                hostname="server-static",
                ip=ipaddress.IPv4Address("192.168.0.5"),
                mode="static",
                status="active",
            ),
            HostEntry(
                hostname="old-switch",
                mac="aa:bb:cc:dd:ee:99",
                mode="reserved",
                status="retired",
            ),
        ],
    )


def test_parse_ip_neigh_json_text_and_nmap_xml() -> None:
    subnet = ipaddress.IPv4Network("192.168.0.0/23")

    json_payload = """[
        {"dst": "192.168.0.10", "lladdr": "aa:bb:cc:dd:ee:10", "state": ["REACHABLE"]},
        {"dst": "192.168.0.99", "state": ["FAILED"]},
        {"dst": "fe80::1", "lladdr": "aa:bb:cc:dd:ee:10", "state": ["REACHABLE"]}
    ]"""
    j_obs = parse_ip_neigh_json(json_payload, subnet=subnet)
    assert len(j_obs) == 1
    assert j_obs[0].ip == ipaddress.IPv4Address("192.168.0.10")

    txt_payload = """
192.168.0.20 dev eth0 lladdr AA:BB:CC:DD:EE:20 STALE
192.168.0.30 dev eth0  INCOMPLETE
10.0.0.1 dev eth0 lladdr 11:22:33:44:55:66 REACHABLE
"""
    t_obs = parse_ip_neigh_text(txt_payload, subnet=subnet)
    assert len(t_obs) == 1
    assert t_obs[0].mac == "aa:bb:cc:dd:ee:20"

    nmap_xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.120" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:55" addrtype="mac"/>
    <hostnames><hostname name="phone.home.arpa"/></hostnames>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.1.121" addrtype="ipv4"/>
  </host>
</nmaprun>"""
    n_obs = parse_nmap_xml(nmap_xml, subnet=subnet)
    assert len(n_obs) == 1
    assert n_obs[0].hostname_hint == "phone.home.arpa"
    assert n_obs[0].mac == "aa:bb:cc:dd:ee:55"


def test_reconcile_discovery_lifecycle_and_safety() -> None:
    inv = _sample_inventory()
    now = datetime(2026, 11, 24, 18, 50, 0, tzinfo=UTC)

    observations = [
        # offline workstation comes back online
        DiscoveredDevice(
            ip=ipaddress.IPv4Address("192.168.0.20"),
            mac="aa:bb:cc:dd:ee:20",
            sources=["neigh:primary"],
        ),
        # static host without MAC learns its MAC
        DiscoveredDevice(
            ip=ipaddress.IPv4Address("192.168.0.5"),
            mac="aa:bb:cc:dd:ee:05",
            sources=["neigh:primary"],
        ),
        # retired device reappears -> must NOT auto-reactivate
        DiscoveredDevice(
            ip=ipaddress.IPv4Address("192.168.1.150"),
            mac="aa:bb:cc:dd:ee:99",
            sources=["lease:primary"],
        ),
        # brand new unknown device -> added as pending
        DiscoveredDevice(
            ip=ipaddress.IPv4Address("192.168.1.120"),
            mac="aa:bb:cc:dd:ee:77",
            hostname_hint="Smart-TV.local",
            sources=["lease:primary", "neigh:primary"],
        ),
        # note: `nas` is NOT in observations -> marked offline, never deleted!
    ]

    report = reconcile_discovery(
        inv,
        observations,
        snapshot_id="20261124T185000Z",
        now=now,
    )

    by_name = {h.hostname: h for h in inv.hosts}
    assert by_name["workstation"].status == "active"
    assert by_name["server-static"].mac == "aa:bb:cc:dd:ee:05"
    assert by_name["old-switch"].status == "retired"
    assert by_name["nas"].status == "offline"
    assert by_name["nas"].ip == ipaddress.IPv4Address("192.168.0.10")
    assert by_name["smart-tv"].status == "pending"
    assert by_name["smart-tv"].mode == "dynamic"

    counts = report.summary_counts
    assert counts["reactivated"] == 1
    assert counts["enriched_mac"] == 1
    assert counts["retired_seen"] == 1
    assert counts["new_pending"] == 1
    assert counts["marked_offline"] == 1


def test_discover_workspace_reads_snapshot_and_respects_dry_run(tmp_path: Path) -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.0/23"},
            "servers": {"primary": {"role": "primary", "host": "192.168.0.2"}},
        }
    )
    save_inventory(_sample_inventory(), tmp_path / "inventory")

    snap_id = "20261124T185000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")

    files = snaps / snap_id / "primary" / "files" / "var" / "lib" / "dhcp" / "db"
    files.mkdir(parents=True)
    (files / "dhcpd.leases").write_text(
        """
        lease 192.168.1.130 {
            starts 2 2026/11/24 18:00:00;
            ends 2 2026/11/24 22:00:00;
            binding state active;
            hardware ethernet aa:bb:cc:dd:ee:88;
            client-hostname "guest-laptop";
        }
        """,
        encoding="utf-8",
    )
    diag = snaps / snap_id / "primary" / "diagnostics"
    diag.mkdir(parents=True)
    (diag / "neighbors.json").write_text(
        '[{"dst": "192.168.0.10", "lladdr": "aa:bb:cc:dd:ee:10", "state": ["REACHABLE"]}]',
        encoding="utf-8",
    )

    dry = discover_workspace(cfg, base_dir=tmp_path, dry_run=True)
    assert dry.summary_counts["new_pending"] == 1
    assert not any(
        h.hostname == "guest-laptop" for h in load_inventory(tmp_path / "inventory").hosts
    )

    applied = discover_workspace(
        cfg,
        base_dir=tmp_path,
        scan=True,
        scanner=lambda _: [
            DiscoveredDevice(
                ip=ipaddress.IPv4Address("192.168.0.35"),
                mac="aa:bb:cc:dd:ee:35",
                sources=["nmap"],
            )
        ],
    )
    assert applied.summary_counts["new_pending"] == 2
    hosts = {h.hostname: h for h in load_inventory(tmp_path / "inventory").hosts}
    assert hosts["guest-laptop"].status == "pending"
    assert hosts["unknown-ddee35"].room == "office"


def test_reconcile_does_not_confirm_different_mac_by_ip_alone() -> None:
    inv = _sample_inventory()
    # 192.168.0.10 belongs to `nas` (mac aa:bb:cc:dd:ee:10), but a different MAC is observed on it.
    report = reconcile_discovery(
        inv,
        [
            DiscoveredDevice(
                ip=ipaddress.IPv4Address("192.168.0.10"),
                mac="11:22:33:44:55:66",
                sources=["neigh:primary"],
            )
        ],
        snapshot_id="20261124T193000Z",
    )
    assert report.summary_counts["ip_conflict"] == 1
    nas = next(h for h in inv.hosts if h.hostname == "nas")
    assert nas.status == "offline"
    assert nas.mac == "aa:bb:cc:dd:ee:10"


def test_reconcile_allows_dynamic_lease_reuse_without_ip_conflict() -> None:
    inv = _sample_inventory()
    inv.hosts.append(
        HostEntry(
            hostname="old-phone",
            zone="main",
            ip=ipaddress.IPv4Address("192.168.1.120"),
            mac="aa:bb:cc:dd:ee:77",
            mode="dynamic",
            status="active",
        )
    )
    report = reconcile_discovery(
        inv,
        [
            DiscoveredDevice(
                ip=ipaddress.IPv4Address("192.168.1.120"),
                mac="aa:bb:cc:dd:ee:88",
                hostname_hint="new-tablet",
                sources=["leases:primary"],
            )
        ],
        snapshot_id="20261125T083000Z",
    )
    assert report.summary_counts["ip_conflict"] == 0
    assert report.summary_counts["new_pending"] == 1
    old_phone = next(h for h in inv.hosts if h.hostname == "old-phone")
    new_tablet = next(h for h in inv.hosts if h.hostname == "new-tablet")
    assert old_phone.ip is None
    assert new_tablet.ip == ipaddress.IPv4Address("192.168.1.120")


def test_reconcile_skips_configured_gateway_without_host_entry() -> None:
    inv = _sample_inventory()
    inv.network.gateway = ipaddress.IPv4Address("192.168.0.1")
    report = reconcile_discovery(
        inv,
        [
            DiscoveredDevice(
                ip=ipaddress.IPv4Address("192.168.0.1"),
                mac="fc:ec:da:43:57:54",
                sources=["neigh:primary"],
            )
        ],
        snapshot_id="20261125T150500Z",
    )
    assert report.summary_counts["new_pending"] == 0
    assert not any(h.ip == ipaddress.IPv4Address("192.168.0.1") for h in inv.hosts)


@pytest.mark.parametrize("coverage", ["complete", "missing", "empty"])
def test_discovery_only_marks_main_lan_offline_with_snapshot_coverage(
    tmp_path: Path, coverage: str
) -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.0/23"},
            "servers": {"primary": {"role": "primary", "host": "192.168.0.2"}},
        }
    )
    inventory = _sample_inventory()
    inventory.network.extra_zones.append(
        HypervisorZoneConfig(domain="vm.lab.home.arpa", subnets=["192.168.50.0/24"])
    )
    inventory.hosts.append(
        HostEntry(
            hostname="routed-vm",
            zone="vm.lab.home.arpa",
            ip=ipaddress.IPv4Address("192.168.50.10"),
            mode="static",
            status="active",
        )
    )
    save_inventory(inventory, tmp_path / "inventory")
    snapshot_id = "20261124T185000Z"
    server = tmp_path / "snapshots" / snapshot_id / "primary"
    diag = server / "diagnostics"
    diag.mkdir(parents=True)
    neighbor = '[{"dst":"192.168.0.35","lladdr":"aa:bb:cc:dd:ee:35","state":["REACHABLE"]}]'
    (diag / "neighbors.json").write_text("[]" if coverage == "empty" else neighbor)
    if coverage != "missing":
        leases = server / "files" / cfg.servers["primary"].paths.dhcpd_leases.lstrip("/")
        leases.parent.mkdir(parents=True)
        leases.touch()

    report = discover_workspace(cfg, base_dir=tmp_path, snapshot_id=snapshot_id)
    hosts = {host.hostname: host for host in load_inventory(tmp_path / "inventory").hosts}
    assert hosts["routed-vm"].status == "active"
    assert hosts["nas"].status == ("offline" if coverage == "complete" else "active")
    if coverage != "complete":
        assert any("Offline detection skipped" in warning for warning in report.warnings)


def test_discovery_filters_expired_leases_and_uses_capture_time(tmp_path: Path) -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.0/23"},
            "servers": {"primary": {"role": "primary", "host": "192.168.0.2"}},
        }
    )
    save_inventory(_sample_inventory(), tmp_path / "inventory")
    snapshot_id = "20261124T185000Z"
    server = tmp_path / "snapshots" / snapshot_id / "primary"
    leases = server / "files" / cfg.servers["primary"].paths.dhcpd_leases.lstrip("/")
    leases.parent.mkdir(parents=True)
    leases.write_text(
        """
        lease 192.168.1.130 {
            ends 2 2026/11/24 18:00:00;
            binding state active;
            hardware ethernet aa:bb:cc:dd:ee:30;
            client-hostname "expired";
        }
        lease 192.168.1.131 {
            ends 2 2026/11/24 19:00:00;
            binding state active;
            hardware ethernet aa:bb:cc:dd:ee:31;
            client-hostname "valid-at-capture";
        }
        """,
        encoding="utf-8",
    )
    discover_workspace(
        cfg, base_dir=tmp_path, snapshot_id=snapshot_id, now=datetime(2026, 11, 29, tzinfo=UTC)
    )
    hosts = {host.hostname: host for host in load_inventory(tmp_path / "inventory").hosts}
    assert "expired" not in hosts
    assert hosts["valid-at-capture"].last_seen == "2026-11-24T18:50:00+00:00"


def test_older_observation_cannot_reactivate_host_marked_offline_later() -> None:
    inventory = _sample_inventory()
    nas = next(host for host in inventory.hosts if host.hostname == "nas")
    assert nas.ip is not None
    reconcile_discovery(
        inventory,
        [DiscoveredDevice(ip=ipaddress.IPv4Address("192.168.0.33"))],
        snapshot_id="later",
        now=datetime(2026, 11, 28, tzinfo=UTC),
    )
    old_observation = DiscoveredDevice(
        ip=nas.ip, mac=nas.mac, observed_at=datetime(2026, 11, 27, tzinfo=UTC)
    )
    report = reconcile_discovery(
        inventory,
        [old_observation],
        snapshot_id="older",
        now=datetime(2026, 11, 29, tzinfo=UTC),
        absence_at=old_observation.observed_at,
    )
    assert nas.status == "offline"
    assert nas.last_seen is None
    assert report.summary_counts["reactivated"] == 0
