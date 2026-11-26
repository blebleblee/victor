"""Unit tests for bootstrapping and merging YAML inventory from snapshots."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from victor.config import VictorConfig
from victor.importer import import_snapshot_to_inventory
from victor.inventory import RoomDef, load_inventory, save_inventory


def _config() -> VictorConfig:
    return VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2"},
            },
        }
    )


def _seed_pull_snapshot(base_dir: Path, snap_id: str = "20261124T183000Z") -> None:
    snaps = base_dir / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
zone "home.arpa" { type master; file "master/home.arpa.zone"; allow-update { key "k"; }; };
zone "lab.home.arpa" { type master; file "master/lab.home.arpa.zone"; allow-update { key "k"; }; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112405 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
ns1 IN A 192.168.0.2
nas IN A 192.168.0.10
files IN CNAME nas.home.arpa.
phone-dyn IN A 192.168.1.110
          IN DHCID ( AABBCCDD )
ext IN A 10.10.10.10
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "lab.home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112402 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
k3s-1 IN A 192.168.0.50
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        """authoritative;
ddns-update-style interim;
failover peer "homelab-dhcp" {
    primary;
    address 192.168.0.2;
    port 647;
    peer address 192.168.0.3;
    peer port 647;
    mclt 1800;
    split 128;
}
subnet 192.168.0.0 netmask 255.255.254.0 {
    option routers 192.168.0.1;
    option domain-name-servers 192.168.0.2, 192.168.0.3;
    pool {
        failover peer "homelab-dhcp";
        range 192.168.1.100 192.168.1.200;
    }
}
host nas_box {
    hardware ethernet aa:bb:cc:dd:ee:10;
    fixed-address 192.168.0.10;
    option host-name "nas";
}
host k3s-1 {
    hardware ethernet aa:bb:cc:dd:ee:50;
    fixed-address 192.168.0.50;
    ddns-hostname "k3s-1.lab.home.arpa";
}
""",
        encoding="utf-8",
    )


def test_import_snapshot_bootstraps_yaml_inventory(tmp_path: Path) -> None:
    _seed_pull_snapshot(tmp_path)
    res = import_snapshot_to_inventory(_config(), base_dir=tmp_path)

    assert res.reserved_hosts == 2
    assert res.static_hosts == 1  # ns1
    assert res.skipped_ddns_records == 1  # phone-dyn with DHCID skipped
    assert res.extra_records == 1  # ext 10.10.10.10 preserved as extra record

    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.gateway == ipaddress.IPv4Address("192.168.0.1")
    assert inv.network.dhcp.dynamic_pools[0].start == ipaddress.IPv4Address("192.168.1.100")
    assert inv.network.zones["main"].serial == 2026112405
    assert inv.network.zones["main"].extra_records[0].owner == "ext.home.arpa."

    by_name = {(h.hostname, h.zone): h for h in inv.hosts}
    assert by_name[("nas", "main")].mode == "reserved"
    assert by_name[("nas", "main")].aliases == ["files"]
    assert by_name[("k3s-1", "lab")].mode == "reserved"
    assert by_name[("ns1", "main")].mode == "static"


def test_import_requires_force_or_merge_and_merge_preserves_rooms(tmp_path: Path) -> None:
    _seed_pull_snapshot(tmp_path)
    import_snapshot_to_inventory(_config(), base_dir=tmp_path)

    with pytest.raises(FileExistsError, match="--merge"):
        import_snapshot_to_inventory(_config(), base_dir=tmp_path)

    # User creates a room and retires/adds a host, then re-imports with --merge.
    inv = load_inventory(tmp_path / "inventory")
    inv.rooms["lab"] = RoomDef(
        start_ip=ipaddress.IPv4Address("192.168.0.50"),
        end_ip=ipaddress.IPv4Address("192.168.0.60"),
        default_zone="lab",
    )
    save_inventory(inv, tmp_path / "inventory")

    merged = import_snapshot_to_inventory(_config(), base_dir=tmp_path, merge=True)
    assert merged.merged_existing_hosts == 3
    assert merged.reserved_hosts == 0
    assert merged.static_hosts == 0

    reloaded = load_inventory(tmp_path / "inventory")
    assert "lab" in reloaded.rooms
    k3s = next(h for h in reloaded.hosts if h.hostname == "k3s-1")
    assert k3s.room == "lab"


def test_import_preserves_authoritative_false_ddns_keys_and_reverse_extra_records(
    tmp_path: Path,
) -> None:
    snap_id = "20261124T192500Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
include "/etc/named.d/ddns.key";
zone "home.arpa" { type master; file "master/home.arpa.zone"; };
zone "0.168.192.in-addr.arpa" { type master; file "master/0.168.192.in-addr.arpa.zone"; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$ORIGIN home.arpa.
$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
$ORIGIN sub.home.arpa.
svc IN TXT "v=1"
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "0.168.192.in-addr.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
1 IN PTR gateway.home.arpa.
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        """ddns-update-style standard;
include "/etc/named.d/ddns.key";
zone home.arpa. {
    primary 192.168.0.2;
    key dhcp-ddns-key;
}
subnet 192.168.0.0 netmask 255.255.254.0 {}
""",
        encoding="utf-8",
    )

    import_snapshot_to_inventory(_config(), base_dir=tmp_path)
    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.dhcp.authoritative is False
    assert inv.network.dhcp.ddns_key_name == "dhcp-ddns-key"
    assert inv.network.dhcp.ddns_key_include == "/etc/named.d/ddns.key"
    assert inv.network.zones["main"].extra_records[0].owner == "svc.sub.home.arpa."
    assert "0.168.192.in-addr.arpa" in inv.network.zones
    assert (
        inv.network.zones["0.168.192.in-addr.arpa"].extra_records[0].rdata == "gateway.home.arpa."
    )


def test_import_handles_fqdn_zone_owners_and_dhcpd_include(tmp_path: Path) -> None:
    snap_id = "20261124T203148Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
zone "example.home" { type master; file "/var/lib/named/example.home"; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "example.home").write_text(
        """$TTL 86400
example.home. IN SOA primary.example.home. root.primary.example.home. (
    2024124532 10800 3600 604800 86400 )
                NS      primary.example.home.
host1.example.home.  A       192.168.10.6
primary.example.home.    A       192.168.10.2
dns1.example.home.   CNAME   primary.example.home.
vmhost.lab.example.home. A   192.168.50.1
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        """authoritative;
ddns-update-style standard;
subnet 192.168.10.0 netmask 255.255.254.0 {
    option routers 192.168.10.1;
}
include "/etc/dhcpd.static";
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.static").write_text(
        """host nas {
    hardware ethernet aa:bb:cc:dd:ee:10;
    fixed-address 192.168.10.10;
}
""",
        encoding="utf-8",
    )

    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.10.0/23",
                "main_domain": "example.home",
                "lab_domain": "lab.example.home",
                "ddns_zones": ["example.home"],
            },
            "servers": {"primary": {"role": "primary", "host": "192.168.10.2"}},
        }
    )

    res = import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    assert res.reserved_hosts == 1
    assert res.static_hosts == 2  # host1 + primary

    inv = load_inventory(tmp_path / "inventory")
    by_name = {(h.hostname, h.zone): h for h in inv.hosts}
    assert ("nas", "main") in by_name
    assert by_name[("host1", "main")].ip == ipaddress.IPv4Address("192.168.10.6")
    assert by_name[("primary", "main")].aliases == ["dns1"]
    assert [r.owner for r in inv.network.zones["main"].extra_records] == [
        "vmhost.lab.example.home."
    ]


def test_import_dnssec_policies_and_extra_hypervisor_zones(tmp_path: Path) -> None:
    snap_id = "20261125T070000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """dnssec-policy "example-no-rotate" {
    keys {
        ksk key-directory lifetime unlimited algorithm ecdsap256sha256;
        zsk key-directory lifetime unlimited algorithm ecdsap256sha256;
    };
};
options { directory "/var/lib/named"; };
zone "example.home" {
    type master;
    file "master/example.home.zone";
    dnssec-policy "example-no-rotate";
    key-directory "/var/lib/named";
    inline-signing yes;
};
zone "lab.example.home" {
    type master;
    file "master/lab.example.home.zone";
};
zone "vmhost.lab.example.home" {
    type master;
    file "master/vmhost.lab.example.home.zone";
};
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "example.home.zone").write_text(
        """$TTL 1D
@ IN SOA primary.example.home. root.example.home. ( 2026112501 3H 15M 1W 1D )
  IN NS primary.example.home.
primary IN A 192.168.10.2
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "lab.example.home.zone").write_text(
        """$TTL 1D
@ IN SOA primary.example.home. root.example.home. ( 2026112501 3H 15M 1W 1D )
  IN NS primary.example.home.
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "vmhost.lab.example.home.zone").write_text(
        """$TTL 1D
@ IN SOA primary.example.home. root.example.home. ( 2026112501 3H 15M 1W 1D )
  IN NS primary.example.home.
vm1 IN A 192.168.50.10
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        "subnet 192.168.10.0 netmask 255.255.254.0 {}\n", encoding="utf-8"
    )

    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.10.0/23",
                "main_domain": "example.home",
                "lab_domain": "lab.example.home",
                "ddns_zones": ["example.home"],
                "extra_zones": [
                    {
                        "domain": "vmhost.lab.example.home",
                        "subnets": ["192.168.50.0/24"],
                        "ddns_enabled": False,
                        "delegated_from": "lab.example.home",
                    }
                ],
            },
            "servers": {"primary": {"role": "primary", "host": "192.168.10.2"}},
        }
    )

    import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    inv = load_inventory(tmp_path / "inventory")
    assert "example-no-rotate" in inv.network.dnssec_policies
    assert inv.network.zones["main"].dnssec_policy == "example-no-rotate"
    assert inv.network.zones["main"].key_directory == "/var/lib/named"
    assert inv.network.zones["main"].inline_signing is True
    assert any(ez.domain == "vmhost.lab.example.home" for ez in inv.network.extra_zones)
    assert inv.network.zones["vmhost.lab.example.home"].name == "vmhost.lab.example.home"
    by_name = {(h.hostname, h.zone): h for h in inv.hosts}
    assert ("vm1", "vmhost.lab.example.home") in by_name
    assert by_name[("vm1", "vmhost.lab.example.home")].ip == ipaddress.IPv4Address("192.168.50.10")


def test_import_preserves_acl_logging_controls_stats_and_warns_unmodeled(tmp_path: Path) -> None:
    snap_id = "20261125T071000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "etc" / "named.conf").write_text(
        """include "/etc/named.d/ddns.key";
include "/etc/rndc.key";
acl "trusted" { 192.168.0.0/23; localhost; };
logging {
    channel default_log { file "/var/log/named/default.log"; severity info; };
    category default { default_log; };
};
controls { inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; }; };
statistics-channels { inet 127.0.0.1 port 8053 allow { trusted; }; };
managed-keys { "." initial-key 257 3 8 "AwEAAa=="; };
options { directory "/var/lib/named"; dnssec-validation no; allow-query { trusted; }; };
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        'include "/etc/named.d/ddns.key";\nsubnet 192.168.0.0 netmask 255.255.254.0 {}\n',
        encoding="utf-8",
    )
    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    res = import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    assert any(
        "Unmodeled named.conf statement(s) (managed-keys)" in w and "/etc/named.conf" in w
        for w in res.warnings
    )
    assert not any("acl" in w or "logging" in w or "controls" in w for w in res.warnings)
    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.acls["trusted"].statements == ["192.168.0.0/23;", "localhost;"]
    assert inv.network.dnssec_validation == "no"
    assert inv.network.allow_query == ["trusted"]
    assert inv.network.logging is not None
    assert "category default { default_log; };" in inv.network.logging.statements
    assert inv.network.controls is not None
    assert 'keys { "rndc-key"; }' in inv.network.controls.statements[0]
    assert inv.network.statistics_channels is not None
    assert "port 8053" in inv.network.statistics_channels.statements[0]
    assert inv.network.dhcp.ddns_key_include == "/etc/named.d/ddns.key"
    assert inv.network.extra_key_includes == ["/etc/rndc.key"]


def test_import_to_build_roundtrip_relative_ns_shared_ip_ttl_and_dhcp_conditionals(
    tmp_path: Path,
) -> None:
    import subprocess

    from victor.build import build_configs

    def _ok_runner(
        cmd: list[str], *, stdin_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        del stdin_bytes
        return subprocess.CompletedProcess(cmd, 0, "", "")

    snap_id = "20261125T120000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
zone "Home.Arpa" { type master; file "master/home.arpa.zone"; };
zone "lab.home.arpa" { type master; file "master/lab.home.arpa.zone"; };
zone "0.168.192.in-addr.arpa" { type master; file "master/0.168.192.in-addr.arpa.zone"; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1 hostmaster ( 2026112501 3H 15M 1W 1D )
@ IN NS  ns1
ns1     IN A    192.168.0.2
printer IN A    192.168.0.40
web     3600 SSHFP 1 1 abcd
$INCLUDE "master/home-extra.inc"
$GENERATE 10-11 dyn-$ A 192.168.0.$
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home-extra.inc").write_text(
        "app 1h HTTPS 1 . alpn=h2\n", encoding="utf-8"
    )
    (files / "var" / "lib" / "named" / "master" / "lab.home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112501 3H 15M 1W 1D )
@ IN NS  ns1.home.arpa.
printer-lab IN A 192.168.0.40
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "0.168.192.in-addr.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112501 3H 15M 1W 1D )
@ IN NS  ns1.home.arpa.
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        """authoritative;
subnet 192.168.0.0 netmask 255.255.254.0 {
    option routers 192.168.0.1;
    pool {
        if substring (option vendor-class-identifier, 0, 9) = "PXEClient" {
            filename "pxelinux.0";
        }
        range 192.168.1.100 192.168.1.200;
    }
}
host printer {
    if exists user-class { filename "ipxe.efi"; }
    hardware ethernet aa:bb:cc:dd:ee:40;
    fixed-address 192.168.0.40;
}
""",
        encoding="utf-8",
    )

    cfg = _config()
    res = import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    assert any("printer-lab.lab.home.arpa" in w and "192.168.0.40" in w for w in res.warnings)
    assert any("$GENERATE" in w for w in res.warnings)

    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.zones["main"].primary_ns == "ns1.home.arpa."
    assert inv.network.zones["main"].admin_email == "hostmaster.home.arpa."
    assert inv.network.zones["main"].nameservers == ["ns1.home.arpa."]
    assert any(
        r.owner == "printer-lab.lab.home.arpa." and r.rtype == "A" and r.rdata == "192.168.0.40"
        for r in inv.network.zones["lab"].extra_records
    )

    manifest = build_configs(cfg, base_dir=tmp_path, validate=True, runner=_ok_runner)
    assert not [v for v in manifest.validations if v.status == "fail"]

    built_main = (
        tmp_path / "generated" / "primary" / "var" / "lib" / "named" / "master" / "home.arpa.zone"
    ).read_text(encoding="utf-8")
    built_lab = (
        tmp_path
        / "generated"
        / "primary"
        / "var"
        / "lib"
        / "named"
        / "master"
        / "lab.home.arpa.zone"
    ).read_text(encoding="utf-8")
    built_rev = (
        tmp_path
        / "generated"
        / "primary"
        / "var"
        / "lib"
        / "named"
        / "master"
        / "0.168.192.in-addr.arpa.zone"
    ).read_text(encoding="utf-8")

    assert "ns1.home.arpa. hostmaster.home.arpa." in built_rev
    assert "@   IN NS   ns1.home.arpa." in built_rev
    assert "3600 IN SSHFP" in built_main
    assert "1h IN HTTPS" in built_main
    assert "printer-lab.lab.home.arpa." in built_lab
    assert "192.168.0.40" in built_lab


def test_import_refuses_missing_zone_include_and_preserves_root_ttl(tmp_path: Path) -> None:
    snap_id = "20261125T130000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
zone "home.arpa" { type master; file "master/home.arpa.zone"; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1 hostmaster ( 2026112501 3H 15M 1W 1D )
  IN NS ns1
$INCLUDE "master/sub.inc"
$INCLUDE "master/missing.inc"
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "sub.inc").write_text(
        '$TTL 60\nshort IN TXT "fast"\n',
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        "subnet 192.168.0.0 netmask 255.255.254.0 {}\n",
        encoding="utf-8",
    )

    cfg = _config()
    with pytest.raises(ValueError, match="missing zone \\$INCLUDE"):
        import_snapshot_to_inventory(cfg, base_dir=tmp_path)

    res = import_snapshot_to_inventory(cfg, base_dir=tmp_path, allow_missing_includes=True)
    assert any("missing.inc" in w for w in res.warnings)
    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.zones["main"].ttl == "1D"
    short_rec = next(
        r for r in inv.network.zones["main"].extra_records if r.owner == "short.home.arpa."
    )
    assert short_rec.ttl == "60"

    # Legacy K*.key $INCLUDE gives migration guidance rather than telling user to re-run pull.
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1 hostmaster ( 2026112501 3H 15M 1W 1D )
  IN NS ns1
$INCLUDE "Khome.arpa.+013+12345.key"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as exc_info:
        import_snapshot_to_inventory(cfg, base_dir=tmp_path, force=True)
    err_msg = str(exc_info.value)
    assert "legacy_dnskey" in err_msg and "dnssec-policy" in err_msg
    assert "Re-run `victor pull`" not in err_msg


def test_import_and_build_isc_subnet_level_range_without_pool_block(tmp_path: Path) -> None:
    from victor.build import build_configs

    snap_id = "20261125T142000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)

    (files / "etc" / "named.conf").write_text(
        """options { directory "/var/lib/named"; };
zone "home.arpa" { type master; file "master/home.arpa.zone"; };
zone "lab.home.arpa" { type master; file "master/lab.home.arpa.zone"; };
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112501 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
ns1 IN A 192.168.0.2
""",
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "lab.home.arpa.zone").write_text(
        """$TTL 1D
@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112501 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
""",
        encoding="utf-8",
    )
    (files / "etc" / "dhcpd.conf").write_text(
        """subnet 192.168.0.0 netmask 255.255.254.0 {
    range 192.168.1.100 192.168.1.200;
    option routers 192.168.0.1;
}
host nas {
    hardware ethernet aa:bb:cc:dd:ee:10;
    fixed-address 192.168.0.10;
}
""",
        encoding="utf-8",
    )

    cfg = _config()
    import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    inv = load_inventory(tmp_path / "inventory")
    assert len(inv.network.dhcp.dynamic_pools) == 1
    assert str(inv.network.dhcp.dynamic_pools[0].start) == "192.168.1.100"
    assert str(inv.network.dhcp.dynamic_pools[0].end) == "192.168.1.200"

    build_configs(cfg, base_dir=tmp_path, validate=False)
    built_dhcpd = (tmp_path / "generated" / "primary" / "etc" / "dhcpd.conf").read_text(
        encoding="utf-8"
    )
    assert "range 192.168.1.100 192.168.1.200;" in built_dhcpd


def test_import_and_build_global_option_routers(tmp_path: Path) -> None:
    from victor.build import build_configs

    snap_id = "20261125T150000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "etc" / "dhcpd.conf").write_text(
        """option routers 192.168.0.1;
subnet 192.168.0.0 netmask 255.255.254.0 {
}
host nas {
    hardware ethernet aa:bb:cc:dd:ee:10;
    fixed-address 192.168.0.10;
}
""",
        encoding="utf-8",
    )

    cfg = _config()
    import_snapshot_to_inventory(cfg, base_dir=tmp_path)
    inv = load_inventory(tmp_path / "inventory")
    assert inv.network.gateway == ipaddress.IPv4Address("192.168.0.1")

    build_configs(cfg, base_dir=tmp_path, validate=False)
    built_dhcpd = (tmp_path / "generated" / "primary" / "etc" / "dhcpd.conf").read_text(
        encoding="utf-8"
    )
    assert "option routers 192.168.0.1;" in built_dhcpd
