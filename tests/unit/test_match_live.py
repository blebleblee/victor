"""Import -> build reproduces a live BIND setup: DHCP-registered names, shared addresses, TTLs,
SOA timers, live zone file names, absent PTRs, no invented delegations, carried named.conf."""

from __future__ import annotations

import io
import re
import tarfile
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from victor.build import BuildError, BuildManifest, build_configs
from victor.config import VictorConfig
from victor.importer import import_snapshot_to_inventory
from victor.inventory import carried_secret_reason, load_carried_files, load_inventory

SNAP = "20261210T073605Z"


def _config(carry: bool) -> VictorConfig:
    return VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.240.0/23",
                "main_domain": "example.test",
                "lab_domain": "lab.example.test",
                "ddns_zones": ["example.test"],
                "carry_live_named_conf": carry,
            },
            "servers": {
                "pri": {"role": "primary", "host": "192.168.240.2"},
                "sec": {"role": "secondary", "host": "192.168.240.167"},
            },
        }
    )


NAMED_PRI = """options { directory "/var/lib/named"; recursion yes; max-cache-size 100m; };
include "/etc/named.d/extra.conf";
include "/etc/rndc.key";
zone "." in { type hint; file "root.hint"; };
zone "10.in-addr.arpa" in { type master; file "/var/lib/named/master/db.empty"; };
zone "example.test" in { type master; file "/var/lib/named/master/example.test";
    allow-update { key rndc-key; }; checkds no; };
zone "lab.example.test" in { type master; file "/var/lib/named/master/lab.example.test"; };
zone "240.168.192.in-addr.arpa" in { type master; file "/var/lib/named/master/db.192.168.240"; };
zone "241.168.192.in-addr.arpa" in { type master; file "/var/lib/named/master/db.192.168.241"; };
"""

NAMED_SEC = """options { directory "/var/lib/named"; };
zone "." in { type hint; file "root.hint"; };
zone "example.test" in { type slave; file "slave/example.test"; masters { 192.168.240.2; }; };
zone "lab.example.test" in { type slave; file "slave/lab.example.test";
    masters { 192.168.240.2; }; };
zone "240.168.192.in-addr.arpa" in { type slave; file "slave/db.192.168.240";
    masters { 192.168.240.2; }; };
zone "241.168.192.in-addr.arpa" in { type slave; file "slave/db.192.168.241";
    masters { 192.168.240.2; }; };
"""

MAIN_ZONE = """$ORIGIN .
$TTL 86400
example.test IN SOA box.example.test. root.box.example.test. ( 7 10800 3600 604800 86400 )
    NS box.example.test.
$ORIGIN example.test.
box A 192.168.240.2
mail A 192.168.240.2
$TTL 3600
cam A 192.168.240.11
$TTL 300
dockge CNAME box
$TTL 1800
phone A 192.168.240.60
    DHCID ( AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= )
"""

LAB_ZONE = """$TTL 86400
@ IN SOA box.example.test. root.box.example.test. ( 3 10800 3600 604800 86400 )
  IN NS box.example.test.
"""

REV200 = """$TTL 86400
@ IN SOA box.example.test. root.box.example.test. ( 5 10800 3600 604800 86400 )
  IN NS box.example.test.
2 IN PTR box.example.test.
11 3600 IN PTR cam.example.test.
60 1800 IN PTR phone.example.test.
60 1800 IN DHCID ( AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= )
"""

REV201 = """$TTL 86400
@ IN SOA box.example.test. root.box.example.test. ( 5 10800 3600 604800 86400 )
  IN NS box.example.test.
"""

DHCPD = """authoritative;
ddns-update-style standard;
update-static-leases on;
subnet 192.168.240.0 netmask 255.255.254.0 {
  option routers 192.168.240.1;
  pool { range 192.168.240.200 192.168.240.254; }
}
host phone { hardware ethernet aa:bb:cc:00:00:60; fixed-address 192.168.240.60;
  ddns-hostname "phone"; }
host watch { hardware ethernet aa:bb:cc:00:00:61; fixed-address 192.168.241.61;
  ddns-hostname "watch"; }
host mgmtilo { hardware ethernet aa:bb:cc:00:00:11; fixed-address 192.168.240.11;
  ddns-hostname "cam"; }
"""


def _seed(base: Path) -> None:
    snaps = base / "snapshots"
    (snaps).mkdir(parents=True)
    (snaps / "LATEST").write_text(SNAP + "\n", encoding="utf-8")
    for srv, named in (("pri", NAMED_PRI), ("sec", NAMED_SEC)):
        files = snaps / SNAP / srv / "files"
        (files / "etc" / "named.d").mkdir(parents=True)
        (files / "var" / "lib" / "named" / "master").mkdir(parents=True)
        (files / "etc" / "named.conf").write_text(named, encoding="utf-8")
        (files / "etc" / "dhcpd.conf").write_text(DHCPD, encoding="utf-8")
        (files / "var" / "lib" / "named" / "root.hint").write_text(
            ". 3600000 NS a.root-servers.net.\n"
        )
        (files / "etc" / "named.d" / "extra.conf").write_text("# nothing\n", encoding="utf-8")
    m = snaps / SNAP / "pri" / "files" / "var" / "lib" / "named" / "master"
    (m / "db.empty").write_text(LAB_ZONE, encoding="utf-8")
    (m / "example.test").write_text(MAIN_ZONE, encoding="utf-8")
    (m / "lab.example.test").write_text(LAB_ZONE, encoding="utf-8")
    (m / "db.192.168.240").write_text(REV200, encoding="utf-8")
    (m / "db.192.168.241").write_text(REV201, encoding="utf-8")


def _build(base: Path, cfg: VictorConfig) -> Path:
    import_snapshot_to_inventory(cfg, base_dir=base, snapshot_id=SNAP, force=True)
    build_configs(cfg, base_dir=base, snapshot_id=SNAP, validate=False)
    return base / "generated"


def _rrs(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        line = line.split(";", 1)[0].strip()
        if line and not line.startswith("$"):
            rows.append(line.split())
    return rows


def test_import_classifies_hosts_like_the_live_zone(tmp_path: Path) -> None:
    cfg = _config(carry=False)
    _seed(tmp_path)
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    inv = load_inventory(tmp_path / "inventory")
    by_name = {h.hostname: h for h in inv.hosts}
    # reservation whose name DHCP registered (A + DHCID): DHCP keeps doing it
    assert by_name["phone"].dns == "ddns"
    # reservation with no record live (device offline): also DHCP-registered
    assert by_name["watch"].dns == "ddns"
    # reservation with a static A: victor writes it, with its TTL and PTR
    assert by_name["cam"].dns == "static"
    assert by_name["cam"].ttl == "3600"
    assert by_name["cam"].ptr is True
    # static host without a PTR live
    assert by_name["box"].ptr is True
    main = inv.network.zones["main"]
    assert (main.refresh, main.retry, main.expire, main.minimum) == (
        "10800",
        "3600",
        "604800",
        "86400",
    )
    assert main.file == "/var/lib/named/master/example.test"
    # second name on the same address stays an A record, CNAME keeps its TTL
    extra = {(r.owner, r.rtype): r for r in main.extra_records}
    assert extra[("mail.example.test.", "A")].rdata == "192.168.240.2"
    assert extra[("dockge.example.test.", "CNAME")].ttl == "300"
    assert "mail" not in by_name["box"].aliases
    assert inv.network.auto_delegations is False
    assert not (tmp_path / "inventory" / "carried").exists()


def test_build_reproduces_live_zones(tmp_path: Path) -> None:
    cfg = _config(carry=False)
    _seed(tmp_path)
    gen = _build(tmp_path, cfg)
    main = (gen / "pri" / "var/lib/named/master/example.test").read_text(encoding="utf-8")
    rows = _rrs(main)
    # no static A for DHCP-registered names; their live A + DHCID kept
    assert ["watch", "IN", "A", "192.168.241.61"] not in rows
    assert any(r[0].startswith("phone") and "DHCID" in r for r in rows)
    assert any(r[0].startswith("phone") and r[-2:] == ["A", "192.168.240.60"] for r in rows)
    assert ["cam", "3600", "IN", "A", "192.168.240.11"] in rows
    assert ["mail.example.test.", "IN", "A", "192.168.240.2"] in rows
    assert not any("CNAME" in r and r[0].startswith("mail") for r in rows)
    assert "3600 ; retry" in main
    lab = (gen / "pri" / "var/lib/named/master/lab.example.test").read_text(encoding="utf-8")
    assert "NS" in lab and "lab.example.test." not in [r[0] for r in _rrs(lab) if "NS" in r][1:]
    main_rows_ns = [r for r in rows if "NS" in r and r[0] != "@"]
    assert main_rows_ns == []  # no delegation of lab invented
    rev = (gen / "pri" / "var/lib/named/master/db.192.168.240").read_text(encoding="utf-8")
    rev_rows = _rrs(rev)
    assert ["11", "3600", "IN", "PTR", "cam.example.test."] in rev_rows
    assert any(r[0].startswith("60.240.") and "DHCID" in r for r in rev_rows)


def test_carried_named_conf_is_written_unchanged(tmp_path: Path) -> None:
    cfg = _config(carry=True)
    _seed(tmp_path)
    gen = _build(tmp_path, cfg)
    carried = load_carried_files(tmp_path / "inventory", "pri")
    assert set(carried) == {
        "/etc/named.conf",
        "/etc/named.d/extra.conf",
        "/var/lib/named/root.hint",
        "/var/lib/named/master/db.empty",
    }
    assert (gen / "pri" / "etc/named.conf").read_text(encoding="utf-8") == NAMED_PRI
    assert (gen / "sec" / "etc/named.conf").read_text(encoding="utf-8") == NAMED_SEC
    assert not (gen / "pri" / "etc/named.d/victor-zones.conf").exists()


def test_carried_named_conf_must_declare_managed_zones(tmp_path: Path) -> None:
    cfg = _config(carry=True)
    _seed(tmp_path)
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    named = tmp_path / "inventory" / "carried" / "pri" / "etc" / "named.conf"
    named.write_text(NAMED_PRI.replace("lab.example.test", "other.test"), encoding="utf-8")
    with pytest.raises(BuildError, match=r"lab\.example\.test"):
        build_configs(cfg, base_dir=tmp_path, snapshot_id=SNAP, validate=False)


def test_carried_files_refuse_key_material() -> None:
    assert carried_secret_reason("/etc/rndc.key", b"") == "key file name"
    assert carried_secret_reason("/etc/named.d/k.conf", b'key "x" { secret "abc"; };') is not None
    assert carried_secret_reason("/etc/named.conf", b'include "/etc/rndc.key";') is None


DHCPD_SKELETON = """authoritative;
ddns-update-style standard;
next-server 192.168.240.2;
if exists user-class and option user-class = "iPXE" { filename "http://x/boot"; }
else { filename "undionly.kpxe"; }
subnet 192.168.240.0 netmask 255.255.254.0 {
  pool { range 192.168.240.200 192.168.240.254; }
}
include "/etc/dhcpd.static";
"""

DHCPD_STATIC = """host apx { hardware ethernet aa:bb:cc:00:00:60; option host-name "app";
  ddns-hostname "app"; fixed-address 192.168.240.60; }
host plug { hardware ethernet aa:bb:cc:00:00:62; fixed-address 192.168.240.62;
  ddns-updates off; }
host tint { hardware ethernet aa:bb:cc:00:00:63; always-broadcast on; }
"""


def _dhcp_config() -> VictorConfig:
    cfg = _config(carry=True).model_dump()
    cfg["network"]["carry_live_dhcpd_conf"] = True
    for srv in cfg["servers"].values():
        srv["paths"]["dhcpd_include"] = "/etc/dhcpd.static"
    return VictorConfig.model_validate(cfg)


def _seed_dhcp(base: Path) -> None:
    _seed(base)
    for srv in ("pri", "sec"):
        etc = base / "snapshots" / SNAP / srv / "files" / "etc"
        (etc / "dhcpd.conf").write_text(DHCPD_SKELETON, encoding="utf-8")
        (etc / "dhcpd.static").write_text(DHCPD_STATIC, encoding="utf-8")


def test_carried_dhcpd_conf_and_verbatim_host_blocks(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp(tmp_path)
    gen = _build(tmp_path, cfg)
    inv = load_inventory(tmp_path / "inventory")
    by_name = {h.hostname: h for h in inv.hosts}
    assert by_name["app"].dhcp_name == "apx"
    assert by_name["plug"].dhcp_statements == ["ddns-updates off"]
    assert by_name["tint"].mode == "dynamic" and by_name["tint"].ip is None
    for srv in ("pri", "sec"):
        assert (gen / srv / "etc/dhcpd.conf").read_text(encoding="utf-8") == DHCPD_SKELETON
        hosts = (gen / srv / "etc/dhcpd.static").read_text(encoding="utf-8")
        # One line per host, `{` tab-aligned, `ddns-updates` first and `fixed-address` last.
        assert hosts == (
            'host apx \t\t{ hardware ethernet aa:bb:cc:00:00:60; option host-name "app"; '
            'ddns-hostname "app"; fixed-address 192.168.240.60; }\n'
            "host plug \t\t{ ddns-updates off; hardware ethernet aa:bb:cc:00:00:62; "
            "fixed-address 192.168.240.62; }\n"
            "host tint \t\t{ hardware ethernet aa:bb:cc:00:00:63; always-broadcast on; }\n"
        )


def test_dhcpd_conf_with_host_blocks_is_not_carried(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed(tmp_path)  # hosts inline in dhcpd.conf, no include
    result = import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    assert any("dhcpd.conf not carried" in w for w in result.warnings)
    assert "/etc/dhcpd.conf" not in load_carried_files(tmp_path / "inventory", "pri")


# box's layout: every zone accepts updates with the rndc key, some are inline-signed.
NAMED_PRI_DYNAMIC = """options { directory "/var/lib/named"; };
dnssec-policy "p" { keys { csk lifetime unlimited algorithm 13; }; };
zone "example.test" in { type master; file "/var/lib/named/master/example.test";
    allow-update { key rndc-key; }; dnssec-policy "p"; inline-signing yes; checkds no; };
zone "lab.example.test" in { type master; file "/var/lib/named/master/lab.example.test";
    dnssec-policy "p"; inline-signing yes; };
zone "240.168.192.in-addr.arpa" in { type master; file "/var/lib/named/master/db.192.168.240";
    update-policy { grant rndc-key zonesub ANY; }; };
zone "241.168.192.in-addr.arpa" in { type master; file "/var/lib/named/master/db.192.168.241";
    allow-update { none; }; };
"""


def _box_like_config() -> VictorConfig:
    cfg = _config(carry=True).model_dump()
    cfg["network"]["ddns_zones"] = []  # victor's own model marks no zone dynamic
    return VictorConfig.model_validate(cfg)


def test_carried_dynamic_zones_are_frozen_and_zone_files_mapped(tmp_path: Path) -> None:
    _seed(tmp_path)
    pri_named = tmp_path / "snapshots" / SNAP / "pri" / "files" / "etc" / "named.conf"
    pri_named.write_text(NAMED_PRI_DYNAMIC, encoding="utf-8")
    cfg = _box_like_config()
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    manifest = build_configs(cfg, base_dir=tmp_path, snapshot_id=SNAP, validate=False)

    # Zones that accept updates are frozen at deploy; inline-signing alone or
    # `allow-update { none; }` do not make a zone dynamic.
    assert manifest.ddns_zones == ["example.test", "240.168.192.in-addr.arpa"]
    assert manifest.zone_files == {
        "/var/lib/named/master/example.test": "example.test",
        "/var/lib/named/master/lab.example.test": "lab.example.test",
        "/var/lib/named/master/db.192.168.240": "240.168.192.in-addr.arpa",
        "/var/lib/named/master/db.192.168.241": "241.168.192.in-addr.arpa",
    }
    required = set(manifest.missing_native_checks())
    assert ("pri", "named-checkzone.example.test") in required
    assert ("pri", "named-checkzone.240.168.192.in-addr.arpa") in required


def test_carried_dynamic_zones_extend_inventory_ddns_zones(tmp_path: Path) -> None:
    _seed(tmp_path)
    pri_named = tmp_path / "snapshots" / SNAP / "pri" / "files" / "etc" / "named.conf"
    pri_named.write_text(NAMED_PRI_DYNAMIC, encoding="utf-8")
    cfg = _config(carry=True)  # ddns_zones: [example.test] -> also both /24 reverse zones
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    manifest = build_configs(cfg, base_dir=tmp_path, snapshot_id=SNAP, validate=False)
    assert sorted(manifest.ddns_zones) == sorted(
        ["example.test", "240.168.192.in-addr.arpa", "241.168.192.in-addr.arpa"]
    )
    assert len(manifest.ddns_zones) == len(set(manifest.ddns_zones))


def _validate_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which: dict[str, str]
) -> tuple[BuildManifest, list[tuple[list[str], list[str], dict[str, str]]]]:
    cfg = _dhcp_config()
    _seed_dhcp(tmp_path)
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    monkeypatch.setattr("victor.build.shutil.which", lambda name: which.get(name))
    runs: list[tuple[list[str], list[str], dict[str, str]]] = []

    def runner(cmd: list[str], *, stdin_bytes: bytes | None = None) -> CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[1] == "info":
            return CompletedProcess(cmd, 0, "ok\n", "")
        names: list[str] = []
        seen: dict[str, str] = {}
        if stdin_bytes is not None:
            with tarfile.open(fileobj=io.BytesIO(stdin_bytes), mode="r:") as tf:
                names = tf.getnames()
        elif "-cf" in cmd:
            conf = Path(cmd[cmd.index("-cf") + 1])
            text = conf.read_text(encoding="utf-8")
            seen["conf"] = text
            for inc in re.findall(r'include "([^"]+)"', text):
                seen[inc] = "exists" if Path(inc).is_file() else "missing"
        runs.append((list(cmd), names, seen))
        return CompletedProcess(cmd, 0, "OK\n", "")

    manifest = build_configs(cfg, base_dir=tmp_path, snapshot_id=SNAP, runner=runner)
    return manifest, runs


def test_container_dhcpd_check_receives_the_carried_include(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest, runs = _validate_with(tmp_path, monkeypatch, {"podman": "/usr/bin/podman"})
    dhcpd_runs = [names for cmd, names, _ in runs if "dhcpd -t" in cmd[-1]]
    assert len(dhcpd_runs) == 2
    for names in dhcpd_runs:
        assert "etc/dhcpd.conf" in names and "etc/dhcpd.static" in names
    zone_runs = [cmd[-1] for cmd, _, _ in runs if "named-checkzone" in cmd[-1]]
    assert any(
        "named-checkzone example.test " in c and "master/example.test" in c for c in zone_runs
    )
    assert manifest.validation_passed is True


def test_local_dhcpd_check_points_the_include_at_the_staged_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, runs = _validate_with(tmp_path, monkeypatch, {"dhcpd": "/usr/sbin/dhcpd"})
    dhcpd_runs = [seen for cmd, _, seen in runs if cmd[0] == "/usr/sbin/dhcpd"]
    assert len(dhcpd_runs) == 2
    for seen in dhcpd_runs:
        assert 'include "/etc/dhcpd.static"' not in seen["conf"]
        staged = [inc for inc in seen if inc.endswith("/etc/dhcpd.static")]
        assert staged and all(seen[inc] == "exists" for inc in staged)


def test_local_dhcpd_check_as_root_still_points_the_include_at_the_staged_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # As root named-checkconf runs chrooted, but dhcpd -t has no chroot: its includes must
    # still be rewritten into the stage, or it reads the host's own /etc/dhcpd.static.
    monkeypatch.setattr("victor.build.os.geteuid", lambda: 0, raising=False)
    _, runs = _validate_with(
        tmp_path, monkeypatch, {"dhcpd": "/usr/sbin/dhcpd", "named-checkconf": "/usr/sbin/nc"}
    )
    dhcpd_runs = [seen for cmd, _, seen in runs if cmd[0] == "/usr/sbin/dhcpd"]
    assert len(dhcpd_runs) == 2
    for seen in dhcpd_runs:
        assert 'include "/etc/dhcpd.static"' not in seen["conf"]
        staged = [inc for inc in seen if inc.endswith("/etc/dhcpd.static")]
        assert staged and all(seen[inc] == "exists" for inc in staged)
    named_runs = [cmd for cmd, _, _ in runs if cmd[0] == "/usr/sbin/nc"]
    assert named_runs and all("-t" in cmd for cmd in named_runs)


# The owner switches reservations off by commenting them out with a tag, so the MAC stays on
# record. One reuses an active host's address, name and MAC; one has no address.
DHCPD_STATIC_OFF = """##############################
### room 192.168.240.60-69
##############################
host apx \t\t{ hardware ethernet aa:bb:cc:00:00:60; option host-name "app"; \
ddns-hostname "app"; fixed-address 192.168.240.60; }   # owner
#OFF-20261216 host oldtv \t{ hardware ethernet aa:bb:cc:00:00:66; option host-name "oldtv"; \
ddns-hostname "oldtv"; fixed-address 192.168.240.66;}
#OFF-20261216 host apx  { hardware ethernet aa:bb:cc:00:00:60; option host-name "app"; \
fixed-address 192.168.240.60; }
host plug \t\t{ ddns-updates off; hardware ethernet aa:bb:cc:00:00:62; \
fixed-address 192.168.240.62; }

# taken space: 60-62
#gone host tint { hardware ethernet aa:bb:cc:00:00:63; always-broadcast on; }
# host labbox { hardware ethernet aa:bb:cc:00:00:70; fixed-address 192.168.241.70; }
"""

EXPECTED_STATIC_OFF = (
    'host apx \t\t{ hardware ethernet aa:bb:cc:00:00:60; option host-name "app"; '
    'ddns-hostname "app"; fixed-address 192.168.240.60; }\n'
    '#OFF-20261216 host apx \t\t{ hardware ethernet aa:bb:cc:00:00:60; option host-name "app"; '
    "fixed-address 192.168.240.60; }\n"
    "host plug \t\t{ ddns-updates off; hardware ethernet aa:bb:cc:00:00:62; "
    "fixed-address 192.168.240.62; }\n"
    '#OFF-20261216 host oldtv \t\t{ hardware ethernet aa:bb:cc:00:00:66; option host-name "oldtv"; '
    'ddns-hostname "oldtv"; fixed-address 192.168.240.66; }\n'
    "# host labbox \t\t{ hardware ethernet aa:bb:cc:00:00:70; fixed-address 192.168.241.70; }\n"
    "#gone host tint \t\t{ hardware ethernet aa:bb:cc:00:00:63; always-broadcast on; }\n"
)


def _seed_dhcp_off(base: Path) -> None:
    _seed(base)
    for srv in ("pri", "sec"):
        etc = base / "snapshots" / SNAP / srv / "files" / "etc"
        (etc / "dhcpd.conf").write_text(DHCPD_SKELETON, encoding="utf-8")
        (etc / "dhcpd.static").write_text(DHCPD_STATIC_OFF, encoding="utf-8")


def test_switched_off_reservations_are_imported_as_retired_hosts(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp_off(tmp_path)
    result = import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    assert result.reserved_hosts == 2  # apx, plug: the commented lines are not active
    assert result.disabled_hosts == 4
    inv = load_inventory(tmp_path / "inventory")
    by_name = {h.hostname: h for h in inv.hosts}
    oldtv = by_name["oldtv"]
    assert (oldtv.status, oldtv.mode) == ("retired", "reserved")
    assert oldtv.dhcp_disabled == "OFF-20261216"
    assert str(oldtv.ip) == "192.168.240.66" and oldtv.dhcp_name is None
    assert oldtv.dhcp_statements == ['option host-name "oldtv"', 'ddns-hostname "oldtv"']
    # Same name, address and MAC as the active `apx`: kept, under a free inventory name.
    assert by_name["app"].status == "active" and by_name["app"].dhcp_disabled is None
    app_off = by_name["app-off"]
    assert app_off.dhcp_name == "apx" and app_off.mac == by_name["app"].mac
    assert app_off.ip == by_name["app"].ip and app_off.dhcp_disabled == "OFF-20261216"
    # Empty tag (`# host ...`), and a block without an address.
    assert by_name["labbox"].dhcp_disabled == "" and by_name["labbox"].zone == "main"
    assert by_name["tint"].dhcp_disabled == "gone" and by_name["tint"].mode == "dynamic"
    assert by_name["tint"].ip is None
    hosts_yaml = (tmp_path / "inventory" / "hosts.yaml").read_text(encoding="utf-8")
    assert "dhcp_disabled: OFF-20261216" in hosts_yaml


def test_switched_off_reservations_build_as_comment_lines_without_dns(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp_off(tmp_path)
    gen = _build(tmp_path, cfg)
    for srv in ("pri", "sec"):
        hosts = (gen / srv / "etc/dhcpd.static").read_text(encoding="utf-8")
        assert hosts == EXPECTED_STATIC_OFF
    # No A, PTR or managed name for a switched-off host.
    names = ("oldtv", "labbox", "tint", "app-off")
    for rel in (
        "var/lib/named/master/example.test",
        "var/lib/named/master/lab.example.test",
        "var/lib/named/master/db.192.168.240",
        "var/lib/named/master/db.192.168.241",
    ):
        text = (gen / "pri" / rel).read_text(encoding="utf-8")
        assert not any(n in text for n in names), rel
    manifest = BuildManifest.model_validate_json(
        (gen / "build-manifest.json").read_text(encoding="utf-8")
    )
    assert not set(names) & set(manifest.managed_hostnames)


def test_switched_off_reservations_round_trip(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp_off(tmp_path)
    gen = _build(tmp_path, cfg)
    first_hosts = (tmp_path / "inventory" / "hosts.yaml").read_text(encoding="utf-8")
    first_static = (gen / "pri" / "etc/dhcpd.static").read_text(encoding="utf-8")
    # The built file as the next live file: import + build give the same inventory and file.
    for srv in ("pri", "sec"):
        etc = tmp_path / "snapshots" / SNAP / srv / "files" / "etc"
        (etc / "dhcpd.static").write_text(first_static, encoding="utf-8")
    gen = _build(tmp_path, cfg)
    assert (tmp_path / "inventory" / "hosts.yaml").read_text(encoding="utf-8") == first_hosts
    assert (gen / "pri" / "etc/dhcpd.static").read_text(encoding="utf-8") == first_static


def test_merge_adds_switched_off_reservation_despite_active_mac(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp(tmp_path)
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    static_text = DHCPD_STATIC + (
        "#OFF host apx-old { hardware ethernet aa:bb:cc:00:00:60; fixed-address 192.168.240.60; }\n"
    )
    for srv in ("pri", "sec"):
        etc = tmp_path / "snapshots" / SNAP / srv / "files" / "etc"
        (etc / "dhcpd.static").write_text(static_text, encoding="utf-8")
    result = import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, merge=True)
    assert result.disabled_hosts == 1
    by_name = {h.hostname: h for h in load_inventory(tmp_path / "inventory").hosts}
    assert by_name["apx-old"].dhcp_disabled == "OFF"
    assert by_name["app"].status == "active"


OLDTV_OFF = (
    "#OFF host oldtv { hardware ethernet aa:bb:cc:00:00:66; fixed-address 192.168.240.66; }\n"
)


def _write_static(base: Path, text: str) -> None:
    for srv in ("pri", "sec"):
        etc = base / "snapshots" / SNAP / srv / "files" / "etc"
        (etc / "dhcpd.static").write_text(text, encoding="utf-8")


def test_bad_switched_off_line_never_aborts_the_import(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp(tmp_path)
    _write_static(
        tmp_path,
        DHCPD_STATIC
        + '#OFF host semi { hardware ethernet aa:bb:cc:00:00:70; option x "a;b{c}"; }\n'
        + '#OFF host a/b { hardware ethernet aa:bb:cc:00:00:71; option host-name "ab"; }\n'
        + "#OFF host ok { hardware ethernet aa:bb:cc:00:00:72; fixed-address 192.168.240.72; }\n",
    )
    result = import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    assert result.disabled_hosts == 1
    assert any(":6: a quoted string holds" in w for w in result.warnings)
    assert any(
        "Skipped switched-off DHCP host 'a/b'" in w and "cannot contain '/'" in w
        for w in result.warnings
    )
    names = {h.hostname for h in load_inventory(tmp_path / "inventory").hosts}
    assert "ok" in names and "semi" not in names


def test_merge_switched_off_hosts_renamed_taken_and_active(tmp_path: Path) -> None:
    cfg = _dhcp_config()
    _seed_dhcp(tmp_path)
    _write_static(
        tmp_path,
        DHCPD_STATIC + OLDTV_OFF,
    )
    import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, force=True)
    inv_dir = tmp_path / "inventory"
    hosts_yaml = inv_dir / "hosts.yaml"
    # The owner renames the switched-off host in the inventory.
    hosts_yaml.write_text(
        hosts_yaml.read_text(encoding="utf-8").replace(
            "hostname: oldtv", "hostname: tv-old\n  dhcp_name: oldtv"
        ),
        encoding="utf-8",
    )
    # Live: oldtv still off; `plug` switched off now (active in the inventory); a new
    # switched-off host whose name is taken by an unrelated host.
    _write_static(
        tmp_path,
        DHCPD_STATIC.replace("host plug {", "#OFF host plug {").replace(
            "fixed-address 192.168.240.62;\n  ddns-updates off; }",
            "fixed-address 192.168.240.62; ddns-updates off; }",
        )
        + OLDTV_OFF
        + "#OFF host box { hardware ethernet aa:bb:cc:00:00:02; fixed-address 192.168.240.3; }\n",
    )
    result = import_snapshot_to_inventory(cfg, base_dir=tmp_path, snapshot_id=SNAP, merge=True)
    hosts = load_inventory(inv_dir).hosts
    # Renamed host recognised by MAC + dhcpd name + tag: not added twice.
    assert [h.hostname for h in hosts if h.dhcp_name == "oldtv"] == ["tv-old"]
    # Name taken by the active static host `box`: added under a free name.
    box_off = next(h for h in hosts if h.hostname == "box-off")
    assert box_off.dhcp_name == "box" and box_off.dhcp_disabled == "OFF"
    # Active in the inventory, switched off live: kept active, with a warning.
    plug = next(h for h in hosts if h.hostname == "plug")
    assert plug.status == "active" and plug.dhcp_disabled is None
    assert any("'plug' is switched off live" in w for w in result.warnings)
    assert result.disabled_hosts == 1
