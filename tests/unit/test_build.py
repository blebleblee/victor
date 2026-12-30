"""Unit tests for deterministic Jinja2 config generation and validation."""

from __future__ import annotations

import io
import ipaddress
import subprocess
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from victor.build import (
    BuildError,
    _DhcpHostView,
    build_configs,
    render_dhcpd_hosts,
    reverse_subnets_for_cidr,
)
from victor.config import HypervisorZoneConfig, VictorConfig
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
    save_inventory,
)
from victor.parsers.bind import parse_named_conf, parse_zone_file
from victor.parsers.dhcpd import parse_dhcpd_conf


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
                "primary": {
                    "role": "primary",
                    "host": "homelab-primary",
                    "ip": "192.168.0.2",
                    "adguard_host": "127.0.0.1",
                    "adguard_port": 5353,
                },
                "secondary": {
                    "role": "secondary",
                    "host": "homelab-nuc",
                    "ip": "192.168.0.3",
                    "adguard_host": "127.0.0.1",
                    "adguard_port": 5353,
                },
            },
        }
    )


def _seed_inventory(base_dir: Path) -> None:
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            main_domain="home.arpa",
            lab_domain="lab.home.arpa",
            dns_servers=[
                ipaddress.IPv4Address("192.168.0.2"),
                ipaddress.IPv4Address("192.168.0.3"),
            ],
            ddns_zones=["home.arpa", "lab.home.arpa"],
            dhcp=DhcpServiceSettings(
                dynamic_pools=[
                    DynamicPoolDef(
                        start=ipaddress.IPv4Address("192.168.1.100"),
                        end=ipaddress.IPv4Address("192.168.1.200"),
                    )
                ]
            ),
            zones={
                "main": ZoneSettings(
                    name="home.arpa",
                    serial=2026112405,
                    nameservers=["ns1.home.arpa.", "ns2.home.arpa."],
                    extra_records=[ZoneExtraRecord(owner="@", rtype="TXT", rdata='"v=spf1 -all"')],
                ),
                "lab": ZoneSettings(
                    name="lab.home.arpa",
                    serial=2026112405,
                    nameservers=["ns1.home.arpa.", "ns2.home.arpa."],
                ),
            },
        ),
        hosts=[
            HostEntry(
                hostname="nas",
                zone="main",
                ip=ipaddress.IPv4Address("192.168.0.10"),
                mac="aa:bb:cc:dd:ee:10",
                mode="reserved",
                status="active",
                aliases=["files"],
            ),
            HostEntry(
                hostname="router",
                zone="main",
                ip=ipaddress.IPv4Address("192.168.0.1"),
                mode="static",
                status="active",
            ),
            HostEntry(
                hostname="k3s-1",
                zone="lab",
                ip=ipaddress.IPv4Address("192.168.1.50"),
                mac="aa:bb:cc:dd:ee:50",
                mode="reserved",
                status="active",
            ),
            HostEntry(
                hostname="old-box",
                zone="main",
                mode="reserved",
                status="retired",
            ),
        ],
    )
    save_inventory(inv, base_dir / "inventory")


def _seed_snapshot_with_ddns(base_dir: Path) -> None:
    snap_id = "20261124T185500Z"
    snaps = base_dir / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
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
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112409 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
guest-phone IN A 192.168.1.120
            IN DHCID ( AABBCC1122 )
; Even if nas had an old DHCID, managed inventory must supersede it:
nas         IN A 192.168.1.199
            IN DHCID ( DEADBEEF )
""",
        encoding="utf-8",
    )


def test_reverse_subnets_for_slash_23() -> None:
    rev = reverse_subnets_for_cidr("192.168.0.0/23")
    assert [r[0] for r in rev] == ["0.168.192.in-addr.arpa", "1.168.192.in-addr.arpa"]


def test_build_renders_primary_secondary_ptrs_and_preserves_ddns(tmp_path: Path) -> None:
    _seed_inventory(tmp_path)
    _seed_snapshot_with_ddns(tmp_path)
    fixed_now = datetime(2026, 11, 24, 18, 56, 0, tzinfo=UTC)

    manifest = build_configs(
        _config(),
        base_dir=tmp_path,
        now=fixed_now,
        runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, "OK\n", ""),
    )

    assert manifest.serials["home.arpa"] == 2026112410  # bumped above snapshot 2026112409
    assert manifest.preserved_ddns_counts["home.arpa"] == 2  # guest-phone A + DHCID, not nas

    gen_dir = tmp_path / "generated"
    assert (gen_dir / "build-manifest.json").is_file()

    # Check primary main zone file
    main_zone_txt = (
        gen_dir / "primary" / "var" / "lib" / "named" / "master" / "home.arpa.zone"
    ).read_text(encoding="utf-8")
    main_zone = parse_zone_file(main_zone_txt, origin="home.arpa")
    assert main_zone.soa is not None
    assert main_zone.soa.serial == 2026112410

    a_map = {r.fqdn: r.rdata for r in main_zone.records if r.rtype == "A"}
    assert a_map["ns1.home.arpa"] == "192.168.0.2"  # synthesized NS glue
    assert a_map["ns2.home.arpa"] == "192.168.0.3"
    assert a_map["nas.home.arpa"] == "192.168.0.10"
    assert a_map["guest-phone.home.arpa"] == "192.168.1.120"  # preserved DDNS
    assert "old-box.home.arpa" not in a_map  # retired excluded

    # Check both /24 reverse PTR zones
    rev0_txt = (
        gen_dir / "primary" / "var" / "lib" / "named" / "master" / "0.168.192.in-addr.arpa.zone"
    ).read_text(encoding="utf-8")
    rev1_txt = (
        gen_dir / "primary" / "var" / "lib" / "named" / "master" / "1.168.192.in-addr.arpa.zone"
    ).read_text(encoding="utf-8")
    assert "10       IN PTR   nas.home.arpa." in rev0_txt
    assert "50       IN PTR   k3s-1.lab.home.arpa." in rev1_txt

    # Check primary vs secondary named.conf
    pri_named = parse_named_conf(
        (gen_dir / "primary" / "etc" / "named.conf").read_text(encoding="utf-8"),
        file_loader=lambda p: (gen_dir / "primary" / p.lstrip("/")).read_text(encoding="utf-8"),
    )
    sec_named = parse_named_conf(
        (gen_dir / "secondary" / "etc" / "named.conf").read_text(encoding="utf-8"),
        file_loader=lambda p: (gen_dir / "secondary" / p.lstrip("/")).read_text(encoding="utf-8"),
    )
    assert pri_named.zones["0.168.192.in-addr.arpa"].zone_type == "master"
    assert sec_named.zones["0.168.192.in-addr.arpa"].zone_type == "slave"
    assert sec_named.zones["home.arpa"].masters == ["192.168.0.2"]

    # Check primary vs secondary dhcpd.conf parity
    pri_dhcp = parse_dhcpd_conf(
        (gen_dir / "primary" / "etc" / "dhcpd.conf").read_text(encoding="utf-8")
    )
    sec_dhcp = parse_dhcpd_conf(
        (gen_dir / "secondary" / "etc" / "dhcpd.conf").read_text(encoding="utf-8")
    )
    assert pri_dhcp.failover_peers["homelab-dhcp"].mclt == 1800
    assert sec_dhcp.failover_peers["homelab-dhcp"].mclt is None
    assert [(h.name, h.mac, h.fixed_addresses) for h in pri_dhcp.hosts] == [
        (h.name, h.mac, h.fixed_addresses) for h in sec_dhcp.hosts
    ]
    assert {h.name for h in pri_dhcp.hosts} == {"nas", "k3s-1-lab"}  # static router excluded


def test_build_require_validation_fails_when_no_validators_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_inventory(tmp_path)
    monkeypatch.setattr("victor.build.shutil.which", lambda _: None)

    with pytest.raises(BuildError, match="require-validation"):
        build_configs(
            _config(),
            base_dir=tmp_path,
            require_validation=True,
        )


def test_partial_validation_marks_build_unvalidated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_inventory(tmp_path)
    monkeypatch.setattr(
        "victor.build.shutil.which",
        lambda name: "/usr/bin/named-checkconf" if name == "named-checkconf" else None,
    )

    def runner(
        cmd: list[str], *, stdin_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, "", "")

    manifest = build_configs(_config(), base_dir=tmp_path, runner=runner)
    assert not manifest.validation_passed
    assert any(
        check.name == "dhcpd -t" and check.status == "skipped" for check in manifest.validations
    )
    with pytest.raises(BuildError, match="dhcpd -t"):
        build_configs(_config(), base_dir=tmp_path, runner=runner, require_validation=True)


def test_failed_build_leaves_generated_dir_clean_and_preserves_midfile_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_inventory(tmp_path)
    snap_id = "20261124T192000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)
    (files / "etc" / "named.conf").write_text(
        'options { directory "/var/lib/named"; };\n'
        'zone "home.arpa" { type master; file "master/home.arpa.zone"; };\n',
        encoding="utf-8",
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        """$ORIGIN home.arpa.
$TTL 1D
@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )
  IN NS ns1.home.arpa.
$ORIGIN sub.home.arpa.
iot IN A 192.168.1.180
    IN DHCID ( AABB1122 )
""",
        encoding="utf-8",
    )

    # First verify failed local validator does NOT leave partial generated/ files behind.
    monkeypatch.setattr(
        "victor.build.shutil.which",
        lambda name: "/usr/bin/named-checkconf" if name == "named-checkconf" else None,
    )
    with pytest.raises(BuildError, match="validation failed"):
        build_configs(
            _config(),
            base_dir=tmp_path,
            runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 1, "", "syntax error"),
        )
    assert not (tmp_path / "generated" / "build-manifest.json").exists()

    # Now succeed and verify mid-file $ORIGIN record kept full FQDN owner `iot.sub.home.arpa.`
    manifest = build_configs(
        _config(),
        base_dir=tmp_path,
        runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, "OK\n", ""),
    )
    assert "0.168.192.in-addr.arpa" in manifest.ddns_zones
    zone_txt = (
        tmp_path / "generated" / "primary" / "var" / "lib" / "named" / "master" / "home.arpa.zone"
    ).read_text(encoding="utf-8")
    assert "iot.sub.home.arpa." in zone_txt


def test_build_output_dir_preserves_unrelated_files(tmp_path: Path) -> None:
    _seed_inventory(tmp_path)
    keep_file = tmp_path / "keep-me.txt"
    keep_file.write_text("do not wipe\n", encoding="utf-8")

    build_configs(
        _config(),
        base_dir=tmp_path,
        output_dir=tmp_path,
        runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, "OK\n", ""),
    )
    assert keep_file.read_text(encoding="utf-8") == "do not wipe\n"
    assert (tmp_path / "primary" / "etc" / "named.conf").is_file()
    assert (tmp_path / "build-manifest.json").is_file()

    # Removed server folder is pruned on rebuild while unrelated files remain safe (R4)
    single_cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2"},
            },
        }
    )
    build_configs(
        single_cfg,
        base_dir=tmp_path,
        output_dir=tmp_path,
        runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, "OK\n", ""),
    )
    assert keep_file.read_text(encoding="utf-8") == "do not wipe\n"
    assert not (tmp_path / "secondary").exists()


def test_docker_validation_streams_tar_without_bind_mounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_inventory(tmp_path)
    monkeypatch.setattr(
        "victor.build.shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    docker_runs: list[tuple[list[str], list[str]]] = []

    def _custom_runner(
        cmd: list[str], *, stdin_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[1] == "info":
            return subprocess.CompletedProcess(cmd, 0, "26.1.0\n", "")
        assert stdin_bytes is not None, f"Expected tar stream on stdin for {cmd}"
        with tarfile.open(fileobj=io.BytesIO(stdin_bytes), mode="r:") as tf:
            names = tf.getnames()
        docker_runs.append((list(cmd), names))
        return subprocess.CompletedProcess(cmd, 0, "OK\n", "")

    manifest = build_configs(
        _config(),
        base_dir=tmp_path,
        validate=True,
        require_validation=True,
        runner=_custom_runner,
    )
    assert any(v.backend == "docker" and v.status == "pass" for v in manifest.validations)
    assert docker_runs
    for cmd, tar_names in docker_runs:
        assert "-v" not in cmd
        assert "-i" in cmd
        assert "--entrypoint" in cmd
        ep_idx = cmd.index("--entrypoint")
        assert cmd[ep_idx + 1] == "sh"
        assert any(name.endswith(".conf") or name.endswith(".zone") for name in tar_names)
    shell_cmds = [cmd[-1] for cmd, _ in docker_runs]
    named_conf_runs = [
        (cmd[-1], names)
        for cmd, names in docker_runs
        if "named-checkconf -t /tmp/victor-stage" in cmd[-1]
    ]
    assert len(named_conf_runs) == 2
    # Both primary AND secondary stage tarballs include named_data_dir subdirs.
    for _, names in named_conf_runs:
        assert "var/lib/named" in names
        assert "var/lib/named/master" in names
        assert "var/lib/named/slave" in names
    assert any("named-checkzone home.arpa" in c for c in shell_cmds)
    assert any("dhcpd -t -cf" in c for c in shell_cmds)


def test_build_dnssec_policy_and_extra_hypervisor_zones(tmp_path: Path) -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
                "extra_zones": [
                    {
                        "domain": "vmhost.lab.home.arpa",
                        "subnets": ["192.168.50.0/24"],
                        "ddns_enabled": False,
                        "delegated_from": "lab.home.arpa",
                    }
                ],
            },
            "servers": {
                "primary": {
                    "role": "primary",
                    "host": "homelab-primary",
                    "ip": "192.168.0.2",
                },
                "secondary": {
                    "role": "secondary",
                    "host": "homelab-nuc",
                    "ip": "192.168.0.3",
                },
            },
        }
    )
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            main_domain="home.arpa",
            lab_domain="lab.home.arpa",
            dns_servers=[
                ipaddress.IPv4Address("192.168.0.2"),
                ipaddress.IPv4Address("192.168.0.3"),
            ],
            ddns_zones=["home.arpa", "lab.home.arpa"],
            dnssec_policies={
                "home-no-rotate": DnssecPolicyConfig(
                    statements=[
                        "keys {",
                        "    ksk key-directory lifetime unlimited algorithm ecdsap256sha256;",
                        "    zsk key-directory lifetime unlimited algorithm ecdsap256sha256;",
                        "};",
                    ]
                )
            },
            extra_zones=[
                HypervisorZoneConfig(
                    domain="vmhost.lab.home.arpa",
                    subnets=["192.168.50.0/24"],
                    ddns_enabled=False,
                    delegated_from="lab.home.arpa",
                )
            ],
            zones={
                "main": ZoneSettings(
                    name="home.arpa",
                    serial=2026112501,
                    nameservers=["ns1.home.arpa.", "ns2.home.arpa."],
                    dnssec_policy="home-no-rotate",
                    key_directory="/var/lib/named",
                    inline_signing=True,
                ),
                "lab": ZoneSettings(
                    name="lab.home.arpa",
                    serial=2026112501,
                    nameservers=["ns1.home.arpa.", "ns2.home.arpa."],
                ),
                "vmhost.lab.home.arpa": ZoneSettings(
                    name="vmhost.lab.home.arpa",
                    serial=2026112501,
                    nameservers=["ns1.home.arpa.", "ns2.home.arpa."],
                ),
            },
        ),
        hosts=[
            HostEntry(
                hostname="vm1",
                zone="vmhost.lab.home.arpa",
                ip=ipaddress.IPv4Address("192.168.50.10"),
                mode="static",
                status="active",
            )
        ],
    )
    save_inventory(inv, tmp_path / "inventory")
    build_configs(
        cfg,
        base_dir=tmp_path,
        validate=False,
        now=datetime(2026, 11, 25, 8, 0, 0, tzinfo=UTC),
    )

    gen = tmp_path / "generated" / "primary"
    named_conf = (gen / "etc" / "named.conf").read_text(encoding="utf-8")
    zones_conf = (gen / "etc" / "named.d" / "victor-zones.conf").read_text(encoding="utf-8")
    parsed_named = parse_named_conf(
        named_conf,
        file_loader=lambda p: zones_conf if p.endswith("victor-zones.conf") else None,
    )
    assert "home-no-rotate" in parsed_named.dnssec_policies
    assert parsed_named.zones["home.arpa"].dnssec_policy == "home-no-rotate"
    assert parsed_named.zones["home.arpa"].inline_signing is True
    assert "vmhost.lab.home.arpa" in parsed_named.zones
    assert "50.168.192.in-addr.arpa" in parsed_named.zones

    lab_zone = parse_zone_file(
        (gen / "var" / "lib" / "named" / "master" / "lab.home.arpa.zone").read_text(
            encoding="utf-8"
        ),
        origin="lab.home.arpa",
    )
    assert any(r.owner == "vmhost.lab.home.arpa." and r.rtype == "NS" for r in lab_zone.records)

    rev_zone = parse_zone_file(
        (gen / "var" / "lib" / "named" / "master" / "50.168.192.in-addr.arpa.zone").read_text(
            encoding="utf-8"
        ),
        origin="50.168.192.in-addr.arpa",
    )
    assert any(
        r.owner == "10" and r.rtype == "PTR" and r.rdata == "vm1.vmhost.lab.home.arpa."
        for r in rev_zone.records
    )
    assert "192.168.0.2" in parsed_named.zones["home.arpa"].allow_update
    assert "192.168.0.3" in parsed_named.zones["home.arpa"].allow_update


def test_build_renders_acl_logging_controls_stats_and_extra_key_includes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from victor.build import _stage_with_dummy_ddns_key
    from victor.inventory import BindStatementBlockConfig, DhcpServiceSettings

    monkeypatch.setattr("victor.build.shutil.which", lambda _: None)

    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.0/23", "main_domain": "home.arpa"},
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2"},
                "secondary": {"role": "secondary", "host": "192.168.0.3"},
            },
        }
    )
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            main_domain="home.arpa",
            acls={
                "trusted": BindStatementBlockConfig(statements=["192.168.0.0/23;", "localhost;"])
            },
            logging=BindStatementBlockConfig(
                statements=[
                    'channel default_log { file "data/named.run"; severity dynamic; };',
                    "category default { default_log; };",
                ]
            ),
            controls=BindStatementBlockConfig(
                statements=['inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; };']
            ),
            statistics_channels=BindStatementBlockConfig(
                statements=["inet 127.0.0.1 port 8053 allow { trusted; };"]
            ),
            dnssec_validation="no",
            allow_query=["trusted"],
            extra_key_includes=["/etc/rndc.key"],
            dhcp=DhcpServiceSettings(
                ddns_key_name="ddns-key",
                ddns_key_include="/etc/named.d/ddns.key",
            ),
            zones={"main": ZoneSettings(name="home.arpa", serial=2026112501)},
        ),
        hosts=[],
    )
    save_inventory(inv, tmp_path / "inventory")
    manifest = build_configs(cfg, base_dir=tmp_path, validate=True)
    self_named = [c for c in manifest.validations if c.name == "self.named_conf"]
    assert self_named and all(c.status == "pass" for c in self_named)

    for role_dir in ("primary", "secondary"):
        named_txt = (tmp_path / "generated" / role_dir / "etc" / "named.conf").read_text(
            encoding="utf-8"
        )
        zones_txt = (
            tmp_path / "generated" / role_dir / "etc" / "named.d" / "victor-zones.conf"
        ).read_text(encoding="utf-8")
        assert named_txt.index('acl "trusted"') < named_txt.index("options {")
        assert 'include "/etc/rndc.key";' in named_txt

        def _load_zones(path: str, zt: str = zones_txt) -> str | None:
            return zt if path.endswith("victor-zones.conf") else None

        parsed = parse_named_conf(named_txt, file_loader=_load_zones)
        assert parsed.acls["trusted"].statements == ["192.168.0.0/23;", "localhost;"]
        assert parsed.dnssec_validation == "no"
        assert parsed.allow_query == ["trusted"]
        assert parsed.allow_recursion == ["trusted"]
        assert parsed.logging is not None
        assert parsed.controls is not None
        assert parsed.statistics_channels is not None

    stage_dir = tmp_path / "stage"
    _stage_with_dummy_ddns_key(
        server_root=tmp_path / "generated" / "primary",
        staging_dir=stage_dir,
        inventory=inv,
    )
    assert 'key "ddns-key"' in (stage_dir / "etc" / "named.d" / "ddns.key").read_text(
        encoding="utf-8"
    )
    assert 'key "rndc-key"' in (stage_dir / "etc" / "rndc.key").read_text(encoding="utf-8")


def test_build_marks_unvalidated_when_skipped_and_scopes_reverse_ddns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_inventory(tmp_path)
    monkeypatch.setattr("victor.build.shutil.which", lambda _: None)
    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
                "extra_zones": [
                    {
                        "domain": "vmhost.lab.home.arpa",
                        "subnets": ["192.168.50.0/24"],
                        "ddns_enabled": False,
                    }
                ],
            },
            "servers": {
                "primary": {"role": "primary", "host": "homelab-primary", "ip": "192.168.0.2"},
                "secondary": {"role": "secondary", "host": "homelab-nuc", "ip": "192.168.0.3"},
            },
        }
    )
    manifest = build_configs(cfg, base_dir=tmp_path, validate=True)
    assert manifest.validation_passed is False
    assert any("marked unvalidated" in w for w in manifest.warnings)
    assert "0.168.192.in-addr.arpa" in manifest.ddns_zones
    assert "50.168.192.in-addr.arpa" not in manifest.ddns_zones


def test_build_omits_failover_peer_when_no_dynamic_pools(tmp_path: Path) -> None:
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            dhcp=DhcpServiceSettings(dynamic_pools=[]),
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
    manifest = build_configs(_config(), base_dir=tmp_path, validate=False)
    assert any("omitted ISC DHCP failover peer" in w for w in manifest.warnings)
    pri_dhcp = parse_dhcpd_conf(
        (tmp_path / "generated" / "primary" / "etc" / "dhcpd.conf").read_text(encoding="utf-8")
    )
    assert not pri_dhcp.failover_peers


@pytest.mark.parametrize("already_built", [False, True])
def test_build_refuses_unowned_files_under_server_output(
    tmp_path: Path, already_built: bool
) -> None:
    _seed_inventory(tmp_path)
    if already_built:
        build_configs(_config(), base_dir=tmp_path, output_dir=tmp_path, validate=False)
    directory = tmp_path / "primary"
    directory.mkdir(exist_ok=True)
    unrelated = directory / "keep.txt"
    unrelated.write_text("unrelated", encoding="utf-8")

    with pytest.raises(BuildError, match="not owned by Victor"):
        build_configs(_config(), base_dir=tmp_path, output_dir=tmp_path, validate=False)

    assert unrelated.read_text(encoding="utf-8") == "unrelated"
    assert (tmp_path / "build-manifest.json").exists() == already_built


def _host_view(name: str, ip: str | None, **kw: object) -> _DhcpHostView:
    fields: dict[str, Any] = {
        "dhcp_name": name,
        "hostname": name,
        "mac": "aa:bb:cc:00:00:01",
        "ip": ip,
        "zone": "main",
        "zone_domain": "example.test",
        **kw,
    }
    return _DhcpHostView(**fields)


def _banner(title: str) -> list[str]:
    return ["#" * len(title), title, "#" * len(title)]


def test_render_dhcpd_hosts_groups_rooms_one_line_per_host() -> None:
    rooms = {
        room_id: RoomDef.model_validate({"description": desc, "start_ip": start, "end_ip": end})
        for room_id, desc, start, end in (
            ("lab", "", "192.168.241.1", "192.168.241.254"),
            ("garaz", "garaz", "192.168.240.30", "192.168.240.39"),
            ("obyvak", "obyvak a loznice", "192.168.240.50", "192.168.240.59"),
        )
    }
    hosts = [
        _host_view("plug", None, statements=["always-broadcast on"]),
        _host_view("tv", "192.168.240.58", room="obyvak"),
        _host_view("vacuum", "192.168.240.76", room="obyvak"),
        _host_view("printer", "192.168.240.38", room="garaz"),
        _host_view("print1", "192.168.240.33", room="garaz"),
        _host_view(
            "lamp",
            "192.168.240.108",
            statements=['option host-name "lamp"', "ddns-updates off"],
            description="RFC compliant\nname",
        ),
        _host_view("node", "192.168.241.10", room="lab", zone="lab", zone_domain="lab.test"),
        _host_view("orphan", "192.168.240.9", room="nowhere"),
        _host_view("a-very-long-hostname-x", "192.168.240.7"),
    ]
    text = render_dhcpd_hosts(hosts, rooms)
    mac = "hardware ethernet aa:bb:cc:00:00:01"

    def line(name: str, ip: str, extra: str = "") -> str:
        names = f'option host-name "{name}"; ddns-hostname "{name}";'
        return f"host {name} \t\t{{ {mac}; {names}{extra} fixed-address {ip}; }}"

    assert text.splitlines() == [
        *_banner("### garaz 192.168.240.30-39"),
        line("print1", "192.168.240.33"),
        line("printer", "192.168.240.38"),
        "",
        *_banner("### obyvak a loznice 192.168.240.50-59"),
        line("tv", "192.168.240.58"),
        line("vacuum", "192.168.240.76"),
        "",
        *_banner("### lab 192.168.241.1-254"),
        line("node", "192.168.241.10", ' option domain-name "lab.test";'),
        "",
        # Unassigned (or unknown-room) hosts last, by IP; a long name gets a single space.
        line("a-very-long-hostname-x", "192.168.240.7").replace(" \t\t{", " {"),
        line("orphan", "192.168.240.9"),
        f"host lamp \t\t{{ ddns-updates off; {mac}; "
        'option host-name "lamp"; fixed-address 192.168.240.108; }   # RFC compliant name',
        f"host plug \t\t{{ {mac}; always-broadcast on; }}",
    ]
    assert text.endswith("}\n")
    # The one-line form still parses back to the same reservations.
    parsed = {h.name: h for h in parse_dhcpd_conf(text).hosts}
    assert parsed["lamp"].fixed_addresses == ["192.168.240.108"]
    assert parsed["lamp"].statements[0] == "ddns-updates off"
    assert parsed["plug"].fixed_addresses == []
    assert len(parsed) == len(hosts)


def test_render_dhcpd_hosts_without_rooms_is_a_plain_ip_ordered_list() -> None:
    hosts = [_host_view("b", "192.168.240.20"), _host_view("a", "192.168.240.10")]
    lines = render_dhcpd_hosts(hosts, {}).splitlines()
    assert [ln.split()[1] for ln in lines] == ["a", "b"]
    assert render_dhcpd_hosts([], {}) == ""
