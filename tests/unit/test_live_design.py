"""`network.import_live_design`: templates reproduce the live options, zones and lab subnets."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from victor.build import build_configs
from victor.config import VictorConfig
from victor.importer import ImportResult, import_snapshot_to_inventory
from victor.inventory import (
    LabSubnetSettings,
    NetworkInventory,
    ServerDesign,
    load_inventory,
)
from victor.parsers.bind import NamedConfig, make_snapshot_file_loader, parse_named_conf
from victor.parsers.dhcpd import DhcpConfig, parse_dhcpd_conf

SNAP = "20261229T220000Z"
PRI, SEC = "192.168.240.2", "192.168.240.167"
FORWARD = ["example.test", "lab.example.test", "one.lab.example.test"]
REVERSE = [f"{n}.168.192.in-addr.arpa" for n in (240, 241, 112, 113)]
ZONE = """$TTL 86400
@ IN SOA ns.example.test. root.example.test. ( 7 10800 3600 604800 86400 )
  IN NS ns.example.test.
"""


def _named(role: str, *, odd_zone: str | None = None) -> str:
    me, other = (PRI, SEC) if role == "primary" else (SEC, PRI)
    out = [
        "acl goodclients { localhost; 192.168.0.0/16; };",
        f"""options {{ directory "/var/lib/named"; dump-file "dump.db";
        listen-on port 53 {{ 127.0.0.1; {me}; }}; listen-on-v6 {{ none; }};
        allow-query {{ goodclients; }}; max-cache-size 100m;
        forwarders {{ 127.0.0.1 port 13053; {other} port 13053; }}; forward only;
        validate-except {{ "a.test"; "b.test"; }}; }};""",
        'include "/etc/named.d/access.conf";',
        'zone "." in { type hint; file "root.hint"; };',
        'zone "10.in-addr.arpa" in { type master; file "master/db.empty"; };',
        'zone "16.172.in-addr.arpa" in { type master; file "master/db.empty"; };',
    ]
    if role == "primary":
        out.append('dnssec-policy "keep" { keys { csk lifetime unlimited algorithm 13; }; };')
    for zone in FORWARD + REVERSE:
        file = zone if zone in FORWARD else f"db.{zone}"
        if role == "primary":
            sign = "" if zone in REVERSE else 'dnssec-policy "keep"; checkds no; '
            update = "none;" if zone == odd_zone else "key rndc-key;"
            out.append(
                f'zone "{zone}" in {{ type master; file "master/{file}"; {sign}'
                f"allow-update {{ {update} }}; allow-transfer {{ key rndc-key; {SEC}; }}; }};"
            )
        else:
            out.append(
                f'zone "{zone}" in {{ type slave; file "slave/{file}"; '
                f"masters {{ {PRI} key rndc-key; }}; allow-update-forwarding {{ localnets; }}; }};"
            )
    return "\n".join(out) + "\n"


def _dhcpd(role: str, *, pool_end: int = 150) -> str:
    me, other = (PRI, SEC) if role == "primary" else (SEC, PRI)
    port, peer_port = (519, 520) if role == "primary" else (520, 519)
    ddns_primary = "ns.example.test" if role == "primary" else PRI
    zones = [z for z in FORWARD + REVERSE if z != "lab.example.test"]
    out = f"""authoritative;
option domain-name-servers {PRI}, {SEC};
default-lease-time 14400;
ddns-update-style standard;
option arch code 93 = unsigned integer 16;
if exists user-class and ( option user-class = "iPXE" ) {{
  filename "http://{PRI}/boot";
}} elsif option arch = 00:07 or option arch = 00:09 {{
  filename "ipxe.efi";
}} else {{
  if option arch = 00:00 {{ filename "undionly.kpxe"; }}
}}
include "/etc/rndc.key";
allow booting;
failover peer "dhcp" {{ {role}; address {me}; port {port}; peer address {other};
  peer port {peer_port}; max-response-delay 60; max-unacked-updates 10;
  load balance max seconds 3; {"mclt 600; split 128;" if role == "primary" else ""} }}
"""
    out += "".join(f"zone {z}. {{ primary {ddns_primary}; key rndc-key; }}\n" for z in zones)
    out += """subnet 192.168.240.0 netmask 255.255.254.0 {
  max-lease-time 172800; ddns-domainname "example.test";
  pool { failover peer "dhcp"; max-lease-time 1800; range 192.168.240.200 192.168.240.254; }
}
include "/etc/dhcpd.static";
"""
    for third, last in ((112, 150), (113, pool_end)):
        net = f"192.168.{third}"
        out += f"""subnet {net}.0 netmask 255.255.255.0 {{ option subnet-mask 255.255.255.0;
  option routers {net}.1; option domain-name "one.lab.example.test";
  option domain-name-servers {PRI}, {SEC}; ddns-domainname "one.lab.example.test";
  pool {{ failover peer "dhcp"; range {net}.50 {net}.{last}; }} }}
"""
    return out


STATIC = """host box-old { hardware ethernet aa:bb:cc:00:00:60; ddns-hostname "box";
  fixed-address 192.168.240.60; }
host plug { hardware ethernet aa:bb:cc:00:00:61; always-broadcast on; }
"""


def _config() -> VictorConfig:
    paths = {"dhcpd_include": "/etc/dhcpd.static"}
    return VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.240.0/23",
                "main_domain": "example.test",
                "lab_domain": "lab.example.test",
                "ddns_zones": ["example.test"],
                "import_live_design": True,
                "extra_zones": [
                    {
                        "domain": "one.lab.example.test",
                        "subnets": ["192.168.112.0/24", "192.168.113.0/24"],
                        "ddns_enabled": True,
                    }
                ],
            },
            "servers": {
                "pri": {"role": "primary", "host": PRI, "paths": paths},
                "sec": {"role": "secondary", "host": SEC, "paths": paths},
            },
        }
    )


def _seed(base: Path, *, odd_zone: str | None = None, pool_end: int = 150) -> Path:
    root = base / "snapshots" / SNAP
    for name, role in (("pri", "primary"), ("sec", "secondary")):
        files = {
            "etc/named.conf": _named(role, odd_zone=odd_zone),
            "etc/dhcpd.conf": _dhcpd(role, pool_end=pool_end),
            "etc/dhcpd.static": STATIC,
            "etc/named.d/access.conf": 'include "/etc/rndc.key";\n',
            "var/lib/named/root.hint": ". 3600000 NS a.root-servers.net.\n",
            "var/lib/named/master/db.empty": ZONE,
        }
        if role == "primary":
            files |= {f"var/lib/named/master/{z}": ZONE for z in FORWARD}
            files |= {f"var/lib/named/master/db.{z}": ZONE for z in REVERSE}
        for rel, text in files.items():
            path = root / name / "files" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    (base / "snapshots" / "LATEST").write_text(SNAP + "\n", encoding="utf-8")
    return root


def _import(base: Path) -> ImportResult:
    return import_snapshot_to_inventory(_config(), base_dir=base, snapshot_id=SNAP)


def _load(root: Path) -> tuple[NamedConfig, DhcpConfig]:
    loader = make_snapshot_file_loader(root)
    named, dhcp = loader("/etc/named.conf"), loader("/etc/dhcpd.conf")
    assert named is not None and dhcp is not None
    return parse_named_conf(named, file_loader=loader), parse_dhcpd_conf(dhcp, file_loader=loader)


@pytest.mark.parametrize("server", ["pri", "sec"])
def test_build_matches_the_live_files(tmp_path: Path, server: str) -> None:
    snap = _seed(tmp_path)
    result = _import(tmp_path)
    assert result.warnings == []
    build_configs(_config(), base_dir=tmp_path, validate=False)
    named, dhcp = _load(tmp_path / "generated" / server)
    live_named, live_dhcp = _load(snap / server / "files")

    assert named.option_statements == live_named.option_statements
    assert named.main_includes == live_named.main_includes
    assert named.acls == live_named.acls
    assert named.dnssec_policies == live_named.dnssec_policies
    assert set(named.zones) == set(live_named.zones)
    for name, zone in live_named.zones.items():
        assert sorted(named.zones[name].statements) == sorted(zone.statements), name

    assert dhcp.global_statements == live_dhcp.global_statements
    assert dhcp.failover_peers == live_dhcp.failover_peers
    assert {z.zone: z for z in dhcp.zones} == {z.zone: z for z in live_dhcp.zones}
    assert {s.cidr: s for s in dhcp.subnets} == {s.cidr: s for s in live_dhcp.subnets}
    assert dhcp.hosts == live_dhcp.hosts
    assert dhcp.main_includes == live_dhcp.main_includes
    static = (tmp_path / "generated" / server / "etc/dhcpd.static").read_text(encoding="utf-8")
    assert "box-old" in static and "always-broadcast on" in static
    assert not (tmp_path / "generated" / server / "etc/named.d/victor-zones.conf").exists()


def test_zones_made_dynamic_by_the_shared_rule_are_frozen_on_deploy(tmp_path: Path) -> None:
    _seed(tmp_path)
    _import(tmp_path)
    manifest = build_configs(_config(), base_dir=tmp_path, validate=False)
    assert set(manifest.ddns_zones) == set(FORWARD + REVERSE)


def test_boot_rules_keep_their_order_and_nesting(tmp_path: Path) -> None:
    _seed(tmp_path)
    _import(tmp_path)
    rules = load_inventory(tmp_path / "inventory").network.dhcp.global_statements
    heads = [r.split(" ", 1)[0] for r in rules]
    assert heads.index("if") + 1 == heads.index("elsif") == heads.index("else") - 1
    assert 'else { if option arch = 00:00 { filename "undionly.kpxe"; } }' in rules


def test_new_lab_subnet_follows_the_rule(tmp_path: Path) -> None:
    _seed(tmp_path)
    _import(tmp_path)
    path = tmp_path / "inventory" / "network.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["extra_zones"].append(
        {"domain": "two.lab.example.test", "subnets": ["192.168.118.0/24"], "ddns_enabled": True}
    )
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    build_configs(_config(), base_dir=tmp_path, validate=False)

    named, dhcp = _load(tmp_path / "generated" / "pri")
    subnet = next(s for s in dhcp.subnets if s.cidr == "192.168.118.0/24")
    assert subnet.routers == ["192.168.118.1"]
    assert subnet.pools[0].ranges == [("192.168.118.50", "192.168.118.150")]
    assert 'ddns-domainname "two.lab.example.test";' in subnet.statements
    assert named.zones["two.lab.example.test"].allow_update == ["key:rndc-key"]
    assert named.zones["118.168.192.in-addr.arpa"].allow_transfer == ["key:rndc-key", SEC]
    assert "two.lab.example.test" in {z.zone for z in dhcp.zones}


def test_exceptions_from_a_rule_are_reported(tmp_path: Path) -> None:
    _seed(tmp_path, odd_zone="lab.example.test", pool_end=99)
    warnings = "\n".join(_import(tmp_path).warnings)
    assert "[pri] zone 'lab.example.test' has other statements" in warnings
    assert "192.168.113.0/24" in warnings and "differs from the lab rule" in warnings


def test_design_settings_are_validated() -> None:
    with pytest.raises(ValidationError, match="Unclosed"):
        ServerDesign(named_options=["forwarders { 127.0.0.1;"])
    with pytest.raises(ValidationError, match="inside the pool"):
        LabSubnetSettings(router=60)
    with pytest.raises(ValidationError, match="does not fit"):
        NetworkInventory.model_validate(
            {
                "extra_zones": [{"domain": "one.test", "subnets": ["192.168.9.0/25"]}],
                "dhcp": {"lab_subnets": {}},
            }
        )
