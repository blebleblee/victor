"""Unit tests for the Victor service & config auditor."""

from __future__ import annotations

from pathlib import Path

from victor.audit import audit_workspace
from victor.config import ServerConfig, VictorConfig
from victor.transport import CommandResult, RemoteTransport


def _base_config() -> VictorConfig:
    return VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "192.168.0.3", "use_sudo": True},
            },
        }
    )


def _write_snapshot_file(root: Path, server: str, remote_path: str, content: str) -> None:
    target = root / server / "files" / remote_path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _write_diag_file(root: Path, server: str, filename: str, content: str) -> None:
    target = root / server / "diagnostics" / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _seed_healthy_snapshot(base_dir: Path, snap_id: str = "20261124T180000Z") -> Path:
    snaps = base_dir / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    snap_root = snaps / snap_id

    primary_named = """
    options {
        directory "/var/lib/named";
        forwarders { 127.0.0.1 port 5353; };
        forward only;
        allow-transfer { 192.168.0.3; };
        also-notify { 192.168.0.3; };
    };
    zone "home.arpa" IN {
        type master;
        file "master/home.arpa.zone";
        allow-update { key "dhcp-key"; };
    };
    zone "lab.home.arpa" IN {
        type master;
        file "master/lab.home.arpa.zone";
        allow-update { key "dhcp-key"; };
    };
    """
    secondary_named = """
    options {
        directory "/var/lib/named";
        forwarders { 127.0.0.1 port 5353; };
        forward only;
    };
    zone "home.arpa" IN {
        type slave;
        file "slave/home.arpa.zone";
        masters { 192.168.0.2; };
    };
    zone "lab.home.arpa" IN {
        type slave;
        file "slave/lab.home.arpa.zone";
        masters { 192.168.0.2; };
    };
    """
    zone_template = """
$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
ns1 IN A 192.168.0.2
"""
    primary_dhcp = """
    authoritative;
    ddns-update-style interim;
    failover peer "homelab-dhcp" {
        primary;
        address 192.168.0.2;
        port 647;
        peer address 192.168.0.3;
        peer port 647;
        max-response-delay 60;
        max-unacked-updates 10;
        load balance max seconds 3;
        mclt 1800;
        split 128;
    }
    subnet 192.168.0.0 netmask 255.255.254.0 {
        pool {
            failover peer "homelab-dhcp";
            range 192.168.0.150 192.168.0.250;
        }
    }
    host nas {
        hardware ethernet aa:bb:cc:dd:ee:10;
        fixed-address 192.168.0.10;
    }
    """
    secondary_dhcp = """
    authoritative;
    ddns-update-style interim;
    failover peer "homelab-dhcp" {
        secondary;
        address 192.168.0.3;
        port 647;
        peer address 192.168.0.2;
        peer port 647;
        max-response-delay 60;
        max-unacked-updates 10;
        load balance max seconds 3;
    }
    subnet 192.168.0.0 netmask 255.255.254.0 {
        pool {
            failover peer "homelab-dhcp";
            range 192.168.0.150 192.168.0.250;
        }
    }
    host nas {
        hardware ethernet AA:BB:CC:DD:EE:10;
        fixed-address 192.168.0.10;
    }
    """

    _write_snapshot_file(snap_root, "primary", "/etc/named.conf", primary_named)
    _write_snapshot_file(
        snap_root, "primary", "/var/lib/named/master/home.arpa.zone", zone_template
    )
    _write_snapshot_file(
        snap_root, "primary", "/var/lib/named/master/lab.home.arpa.zone", zone_template
    )
    _write_snapshot_file(snap_root, "primary", "/etc/dhcpd.conf", primary_dhcp)
    _write_snapshot_file(snap_root, "primary", "/etc/sysconfig/dhcpd", 'DHCPD_INTERFACE="eth0"\n')

    _write_snapshot_file(snap_root, "secondary", "/etc/named.conf", secondary_named)
    _write_snapshot_file(snap_root, "secondary", "/etc/dhcpd.conf", secondary_dhcp)
    _write_snapshot_file(snap_root, "secondary", "/etc/sysconfig/dhcpd", 'DHCPD_INTERFACE="eth0"\n')

    for srv in ("primary", "secondary"):
        _write_diag_file(snap_root, srv, "services.txt", "active\nactive\n")
        _write_diag_file(snap_root, srv, "sockets.txt", "udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:*\n")

    return snap_root


def test_audit_healthy_snapshot_passes(tmp_path: Path) -> None:
    _seed_healthy_snapshot(tmp_path)
    report = audit_workspace(_base_config(), base_dir=tmp_path)

    assert not report.has_failures(strict=True)
    assert report.counts["fail"] == 0
    assert report.counts["warn"] == 0
    assert report.counts["pass"] > 0


def test_audit_detects_dhcp_drift_failover_errors_and_adguard_mismatch(tmp_path: Path) -> None:
    snap_root = _seed_healthy_snapshot(tmp_path)

    # Break secondary named.conf (wrong forwarder port) and secondary dhcpd.conf (drift + mclt bug).
    _write_snapshot_file(
        snap_root,
        "secondary",
        "/etc/named.conf",
        """
        options {
            directory "/var/lib/named";
            forwarders { 8.8.8.8 port 53; };
        };
        zone "home.arpa" { type slave; masters { 192.168.0.2; }; };
        zone "lab.home.arpa" { type slave; masters { 192.168.0.2; }; };
        """,
    )
    _write_snapshot_file(
        snap_root,
        "secondary",
        "/etc/dhcpd.conf",
        """
        failover peer "homelab-dhcp" {
            secondary;
            address 192.168.0.3;
            port 647;
            peer address 192.168.0.2;
            peer port 647;
            mclt 1800;
        }
        subnet 192.168.0.0 netmask 255.255.254.0 {
            pool {
                failover peer "homelab-dhcp";
                range 192.168.0.150 192.168.0.240;
            }
        }
        host nas {
            hardware ethernet aa:bb:cc:dd:ee:10;
            fixed-address 192.168.0.160;
        }
        host printer {
            hardware ethernet aa:bb:cc:dd:ee:20;
            fixed-address 192.168.0.20;
        }
        """,
    )
    _write_snapshot_file(snap_root, "secondary", "/etc/sysconfig/dhcpd", 'DHCPD_INTERFACE=""\n')

    report = audit_workspace(_base_config(), base_dir=tmp_path)
    assert report.has_failures()
    ids = {f.check_id: f for f in report.findings}

    assert ids["adguard.forwarders"].severity == "fail"
    assert ids["dhcp.failover.peer.homelab-dhcp"].severity == "fail"
    assert ids["dhcp.failover.pools"].severity == "fail"
    assert ids["dhcp.reservations.parity.mismatch"].severity == "fail"
    assert ids["dhcp.reservations.parity.missing_primary"].severity == "fail"
    assert ids["dhcp.reservation.nas.pool_overlap"].severity == "fail"
    assert ids["dhcp.sysconfig.interface"].severity == "warn"


class _FakeLiveTransport(RemoteTransport):
    def __init__(self, server: ServerConfig, *, secondary_lag: bool = False) -> None:
        self.server = server
        self.secondary_lag = secondary_lag
        self.closed = False

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        if command.startswith("dig @127.0.0.1"):
            lag = self.server.role == "secondary" and self.secondary_lag
            serial = "2026112400" if lag else "2026112401"
            out = f"ns1.home.arpa. admin.home.arpa. {serial} 10800 900 604800 86400\n"
            return CommandResult(command, 0, out, "")
        if command.startswith("dig @"):
            return CommandResult(command, 0, "a.root-servers.net.\n", "")
        if command.startswith("named-checkzone"):
            out = "zone home.arpa/IN: loaded serial 2026112401\nOK\n"
            return CommandResult(command, 0, out, "")
        return CommandResult(command, 0, "", "")

    def file_exists(self, remote_path: str) -> bool:
        return False

    def is_dir(self, remote_path: str) -> bool:
        return False

    def read_bytes(self, remote_path: str) -> bytes:
        return b""

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        return None

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        return []

    def close(self) -> None:
        self.closed = True


def test_audit_live_checks_and_soa_drift(tmp_path: Path) -> None:
    _seed_healthy_snapshot(tmp_path)
    transports: list[_FakeLiveTransport] = []

    def factory(server: ServerConfig) -> RemoteTransport:
        tr = _FakeLiveTransport(server, secondary_lag=True)
        transports.append(tr)
        return tr

    report = audit_workspace(
        _base_config(),
        base_dir=tmp_path,
        live=True,
        transport_factory=factory,
    )
    assert report.live_checks_run is True
    assert all(tr.closed for tr in transports)
    by_id = {f.check_id: f for f in report.findings}
    assert by_id["live.bind.checkconf"].severity == "pass"
    assert by_id["live.dhcp.syntax"].severity == "pass"
    assert by_id["live.adguard.dig"].severity == "pass"
    assert by_id["live.bind.soa_sync.home.arpa"].severity == "warn"


def test_audit_dnssec_and_extra_hypervisor_zones(tmp_path: Path) -> None:
    snap_root = _seed_healthy_snapshot(tmp_path)
    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
                "extra_zones": [
                    {
                        "domain": "vmhost.home.arpa",
                        "subnets": ["192.168.50.0/24"],
                        "ddns_enabled": False,
                    }
                ],
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "192.168.0.3", "use_sudo": True},
            },
        }
    )

    _write_snapshot_file(
        snap_root,
        "primary",
        "/etc/named.conf",
        """
        dnssec-policy "home-no-rotate" {
            keys {
                ksk key-directory lifetime unlimited algorithm ecdsap256sha256;
                zsk key-directory lifetime unlimited algorithm ecdsap256sha256;
            };
        };
        options {
            directory "/var/lib/named";
            forwarders { 127.0.0.1 port 5353; };
            forward only;
            allow-transfer { 192.168.0.3; };
            also-notify { 192.168.0.3; };
        };
        zone "home.arpa" IN {
            type master;
            file "master/home.arpa.zone";
            allow-update { key "dhcp-key"; };
            dnssec-policy "home-no-rotate";
            key-directory "/var/lib/named";
            inline-signing yes;
        };
        zone "lab.home.arpa" IN {
            type master;
            file "master/lab.home.arpa.zone";
            allow-update { key "dhcp-key"; };
        };
        zone "vmhost.home.arpa" IN {
            type master;
            file "master/vmhost.home.arpa.zone";
        };
        zone "50.168.192.in-addr.arpa" IN {
            type master;
            file "master/50.168.192.in-addr.arpa.zone";
        };
        """,
    )
    _write_snapshot_file(
        snap_root,
        "secondary",
        "/etc/named.conf",
        """
        options {
            directory "/var/lib/named";
            forwarders { 127.0.0.1 port 5353; };
            forward only;
        };
        zone "home.arpa" IN { type slave; file "slave/home.arpa.zone"; masters { 192.168.0.2; }; };
        zone "lab.home.arpa" IN {
            type slave;
            file "slave/lab.home.arpa.zone";
            masters { 192.168.0.2; };
        };
        zone "vmhost.home.arpa" IN {
            type slave;
            file "slave/vmhost.home.arpa.zone";
            masters { 192.168.0.2; };
        };
        zone "50.168.192.in-addr.arpa" IN {
            type slave;
            file "slave/50.168.192.in-addr.arpa.zone";
            masters { 192.168.0.2; };
        };
        """,
    )
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/vmhost.home.arpa.zone",
        "$TTL 1D\n@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )\n"
        "  IN NS ns1.home.arpa.\nvm1 IN A 192.168.50.10\n",
    )
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/50.168.192.in-addr.arpa.zone",
        "$TTL 1D\n@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )\n"
        "  IN NS ns1.home.arpa.\n10 IN PTR vm1.vmhost.home.arpa.\n",
    )

    class _DnssecLiveTransport(_FakeLiveTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("ls -1 ") and ".private" in command:
                return CommandResult(
                    command, 0, "/var/lib/named/Khome.arpa.+013+12345.private\n", ""
                )
            if " DNSKEY " in command:
                return CommandResult(command, 0, "257 3 13 AwEAA...\n", "")
            return super().run(command, sudo=sudo)

    report = audit_workspace(
        cfg,
        base_dir=tmp_path,
        live=True,
        transport_factory=lambda s: _DnssecLiveTransport(s, secondary_lag=False),
    )
    by_id = {f.check_id: f for f in report.findings}
    assert by_id["bind.zone.home.arpa.dnssec_policy"].severity == "pass"
    assert by_id["bind.zone.vmhost.home.arpa"].severity == "pass"
    assert by_id["bind.zone.50.168.192.in-addr.arpa"].severity == "pass"
    assert by_id["live.bind.dnssec_keys.home.arpa"].severity == "pass"
    assert by_id["live.bind.dnskey.home.arpa"].severity == "pass"
    assert not report.has_failures(strict=True)

    # Undefined dnssec-policy on dynamic zone (no inline-signing warning), static missing
    # inline-signing warning, and built-in `none` policy recognized without warning.
    _write_snapshot_file(
        snap_root,
        "primary",
        "/etc/named.conf",
        """
        options { directory "/var/lib/named"; };
        zone "Home.Arpa" IN {
            type master;
            file "master/home.arpa.zone";
            allow-update { key "dhcp-key"; };
            dnssec-policy "missing-policy";
        };
        zone "vmhost.home.arpa" IN {
            type master;
            file "master/vmhost.home.arpa.zone";
            allow-update { none; };
            dnssec-policy "default";
        };
        zone "lab.home.arpa" IN {
            type master;
            file "master/lab.home.arpa.zone";
            allow-update { none; };
            dnssec-policy "none";
        };
        """,
    )
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/home.arpa.zone",
        "$TTL 1D\n@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )\n"
        '  IN NS ns1.home.arpa.\n$INCLUDE "Khome.arpa.+013+12345.key"\n'
        "$GENERATE 10-12 host-$ A 192.168.0.$\n",
    )
    bad_report = audit_workspace(
        cfg,
        base_dir=tmp_path,
        live=True,
        transport_factory=lambda s: _FakeLiveTransport(s),
    )
    bad_by_id = {f.check_id: f for f in bad_report.findings}
    assert bad_by_id["bind.zone.home.arpa.dnssec_policy"].severity == "fail"
    assert "bind.zone.home.arpa.inline_signing" not in bad_by_id
    assert bad_by_id["bind.zone.vmhost.home.arpa.dnssec_policy"].severity == "pass"
    assert bad_by_id["bind.zone.vmhost.home.arpa.inline_signing"].severity == "warn"
    assert bad_by_id["bind.zone.lab.home.arpa.ddns"].severity == "warn"
    assert bad_by_id["bind.zone.lab.home.arpa.dnssec_policy"].severity == "pass"
    assert "bind.zone.lab.home.arpa.inline_signing" not in bad_by_id
    assert bad_by_id["bind.zonefile.home.arpa.legacy_dnskey"].severity == "info"
    assert bad_by_id["bind.zonefile.home.arpa.warnings"].severity == "warn"
    assert bad_by_id["live.bind.dnssec_keys.home.arpa"].severity == "fail"


def test_audit_bind_zone_acls_records_and_inventory_drift_edges(tmp_path: Path) -> None:
    snap_id = "20261125T093000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    snap_root = snaps / snap_id

    _write_snapshot_file(
        snap_root,
        "primary",
        "/etc/named.conf",
        """
        options {
            directory "/var/lib/named";
            forwarders { 127.0.0.1 port 5353; };
            forward first;
        };
        include "/etc/named.d/missing.conf";
        zone "home.arpa" IN {
            type master;
            file "master/home.arpa.zone";
            allow-transfer { any; };
            dnssec-policy "default";
        };
        zone "lab.home.arpa" IN {
            type master;
            file "master/missing.zone";
        };
        zone "0.168.192.in-addr.arpa" IN {
            type slave;
            masters { 192.168.0.2; };
        };
        """,
    )
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/home.arpa.zone",
        """$TTL 1D
@ IN DNSKEY 257 3 13 AwEAA==
dup IN A 192.168.0.50
dup IN A 192.168.0.51
ext IN A 10.10.10.10
bad IN A not_an_ip
""",
    )
    _write_snapshot_file(
        snap_root,
        "secondary",
        "/etc/named.conf",
        """
        options { directory "/var/lib/named"; };
        zone "home.arpa" IN { type slave; };
        zone "lab.home.arpa" IN { type master; file "master/wrong.zone"; };
        """,
    )
    _write_diag_file(snap_root, "primary", "services.txt", "inactive\nactive\n")
    _write_diag_file(snap_root, "primary", "sockets.txt", "udp 127.0.0.1:9999\n")

    inv_dir = tmp_path / "inventory"
    inv_dir.mkdir()
    (inv_dir / "network.yaml").write_text(
        "subnet_cidr: 192.168.100.0/24\nmain_domain: other.arpa\nlab_domain: lab.other.arpa\n",
        encoding="utf-8",
    )
    (inv_dir / "rooms.yaml").write_text("rooms: {}\n", encoding="utf-8")
    (inv_dir / "hosts.yaml").write_text("hosts: []\n", encoding="utf-8")

    report = audit_workspace(_base_config(), base_dir=tmp_path)
    by_pair = {(f.server, f.check_id): f for f in report.findings}
    assert by_pair[("primary", "bind.includes")].severity == "warn"
    assert by_pair[("primary", "adguard.forward_mode")].severity == "warn"
    assert by_pair[("secondary", "adguard.forwarders")].severity == "fail"
    assert by_pair[("primary", "bind.zone.0.168.192.in-addr.arpa.type")].severity == "fail"
    assert by_pair[("primary", "bind.zone.home.arpa.transfer_acl")].severity == "warn"
    assert by_pair[("primary", "bind.zone.home.arpa.inline_signing")].severity == "warn"
    assert by_pair[("primary", "bind.zone.home.arpa.notify")].severity == "info"
    assert by_pair[("primary", "bind.zone.home.arpa.ddns")].severity == "warn"
    assert by_pair[("primary", "bind.zonefile.home.arpa.soa")].severity == "fail"
    assert by_pair[("primary", "bind.zonefile.home.arpa.legacy_dnskey")].severity == "info"
    assert by_pair[("primary", "bind.zonefile.home.arpa.multi_a")].severity == "info"
    assert by_pair[("primary", "bind.zonefile.home.arpa.subnet")].severity == "info"
    assert by_pair[("primary", "bind.zonefile.home.arpa.a_syntax")].severity == "fail"
    assert by_pair[("primary", "bind.zonefile.lab.home.arpa")].severity == "fail"
    assert by_pair[("secondary", "bind.zone.home.arpa.masters")].severity == "fail"
    assert by_pair[("secondary", "bind.zone.lab.home.arpa.type")].severity == "fail"
    assert by_pair[("primary", "dhcp.dhcpd_conf")].severity == "fail"
    assert by_pair[("primary", "runtime.services")].severity == "warn"
    assert by_pair[("primary", "runtime.adguard_socket")].severity == "warn"
    assert by_pair[("inventory", "inventory.network_drift")].severity == "warn"


def test_build_then_audit_poolless_reservation_only_passes_failover_check(tmp_path: Path) -> None:
    import ipaddress

    from victor.build import build_configs
    from victor.inventory import HostEntry, Inventory, NetworkInventory, save_inventory

    cfg = _base_config()
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            main_domain="home.arpa",
            lab_domain="lab.home.arpa",
            ddns_zones=["home.arpa", "lab.home.arpa"],
        ),
        hosts=[
            HostEntry(
                hostname="nas",
                zone="main",
                ip=ipaddress.IPv4Address("192.168.0.10"),
                mac="aa:bb:cc:dd:ee:10",
                mode="reserved",
                status="active",
            )
        ],
    )
    save_inventory(inv, tmp_path / "inventory")
    build_configs(cfg, base_dir=tmp_path, validate=False)

    snap_id = "20261125T141500Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    for srv_name in ("primary", "secondary"):
        src_dir = tmp_path / "generated" / srv_name
        dst_dir = snaps / snap_id / srv_name / "files"
        dst_dir.mkdir(parents=True, exist_ok=True)
        for src_file in src_dir.rglob("*"):
            if src_file.is_file():
                rel = src_file.relative_to(src_dir)
                target = dst_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(src_file.read_bytes())

    report = audit_workspace(cfg, base_dir=tmp_path)
    by_pair = {(f.server, f.check_id): f for f in report.findings}
    assert by_pair[("cluster", "dhcp.failover.configured")].severity == "pass"
    assert not any(f.category == "dhcp" and f.severity == "fail" for f in report.findings)

    # Dynamic pools without failover still fail audit (both explicit pool and bare subnet range).
    bare_range_dhcpd = (
        "subnet 192.168.0.0 netmask 255.255.254.0 {\n    range 192.168.1.10 192.168.1.20;\n}\n"
    )
    _write_snapshot_file(snaps / snap_id, "primary", "/etc/dhcpd.conf", bare_range_dhcpd)
    _write_snapshot_file(snaps / snap_id, "secondary", "/etc/dhcpd.conf", bare_range_dhcpd)
    pool_report = audit_workspace(cfg, base_dir=tmp_path)
    pool_ids = {f.check_id: f for f in pool_report.findings}
    assert pool_ids["dhcp.failover.configured"].severity == "fail"


def test_audit_flags_occluded_parent_records_and_out_of_zone_records(tmp_path: Path) -> None:
    snap_root = _seed_healthy_snapshot(tmp_path)
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/home.arpa.zone",
        """$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
ns1 IN A 192.168.0.2
lab.home.arpa. IN NS ns1.lab.home.arpa.
ns1.lab.home.arpa. IN A 192.168.0.2
hidden.lab.home.arpa. IN A 192.168.0.50
""",
    )
    _write_snapshot_file(
        snap_root,
        "primary",
        "/var/lib/named/master/lab.home.arpa.zone",
        """$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
ns1 IN A 192.168.0.2
wrong.other.example. IN A 192.168.0.60
""",
    )
    report = audit_workspace(_base_config(), base_dir=tmp_path)
    by_id = {f.check_id: f for f in report.findings}
    occ = by_id["bind.zonefile.home.arpa.occluded_records"]
    assert occ.severity == "fail"
    assert "1 hidden record(s)" in occ.title
    assert "hidden.lab.home.arpa" in occ.detail
    assert "ns1.lab.home.arpa" not in occ.detail

    ooz = by_id["bind.zonefile.lab.home.arpa.out_of_zone"]
    assert ooz.severity == "warn"
    assert "1 out-of-zone record(s)" in ooz.title
    assert "wrong.other.example" in ooz.detail
