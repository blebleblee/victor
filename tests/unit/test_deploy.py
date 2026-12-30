"""Unit tests for atomic SSH deployment, DDNS freeze/thaw, and auto-rollback."""

from __future__ import annotations

import ipaddress
import posixpath
import shlex
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from victor.build import BuildManifest, build_configs
from victor.config import HypervisorZoneConfig, ServerConfig, VictorConfig
from victor.deploy import DeployError, deploy_workspace
from victor.inventory import (
    DhcpServiceSettings,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    ZoneSettings,
    load_inventory,
    save_inventory,
)
from victor.parsers.bind import parse_zone_file
from victor.transport import CommandResult, RemoteTransport


@pytest.fixture(autouse=True)
def skip_smoke_retry_delays(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("victor.deploy.time.sleep", lambda _seconds: None)


class FakeDeployTransport(RemoteTransport):
    """In-memory SSH/SFTP simulator supporting backup, staging, swap, and rollback."""

    def __init__(
        self,
        server: ServerConfig,
        *,
        files: dict[str, bytes] | None = None,
        fail_command_prefix: str | None = None,
        fail_on_swap_target: str | None = None,
        fail_smoke_dig: bool = False,
    ) -> None:
        self.server = server
        self.files: dict[str, bytes] = dict(files or {})
        self.fail_command_prefix = fail_command_prefix
        self.fail_on_swap_target = fail_on_swap_target
        self.fail_smoke_dig = fail_smoke_dig
        self.commands: list[str] = []
        self.stage_counter = 0
        self.closed = False
        self.transfer_source: FakeDeployTransport | None = None
        self.zone_paths: dict[str, str] = {}

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        full = f"sudo -n {command}" if (sudo and self.server.use_sudo) else command
        self.commands.append(full)

        if self.fail_command_prefix and command.startswith(self.fail_command_prefix):
            return CommandResult(full, 1, "", f"Simulated failure for {command}")

        if command.startswith("mktemp -d "):
            self.stage_counter += 1
            path = f"/tmp/victor-stage.test{self.stage_counter}"
            return CommandResult(full, 0, path + "\n", "")

        if " && cp " in command:
            _, cp_part = command.split(" && ", maxsplit=1)
            tokens = shlex.split(cp_part)
            src, dst = tokens[-2], tokens[-1]
            if self.fail_on_swap_target and dst == self.fail_on_swap_target:
                return CommandResult(full, 1, "", f"Simulated partial swap failure on {dst}")
            if src not in self.files:
                return CommandResult(full, 1, "", f"Missing source {src}")
            self.files[dst] = self.files[src]
            return CommandResult(full, 0, "", "")

        if command.startswith("cp -p ") or command.startswith("cp "):
            tokens = shlex.split(command)
            src, dst = tokens[-2], tokens[-1]
            if src not in self.files:
                return CommandResult(full, 1, "", f"Missing source {src}")
            self.files[dst] = self.files[src]
            return CommandResult(full, 0, "", "")

        if command.startswith("rm -f "):
            target = shlex.split(command)[-1]
            self.files.pop(target, None)
            return CommandResult(full, 0, "", "")

        if command.startswith("rm -rf "):
            prefix = shlex.split(command)[-1].rstrip("/") + "/"
            for key in [k for k in self.files if k.startswith(prefix)]:
                del self.files[key]
            return CommandResult(full, 0, "", "")

        if command.startswith("systemctl is-active "):
            return CommandResult(full, 0, "active\nactive\n", "")

        if command.startswith("dig @127.0.0.1"):
            if self.fail_smoke_dig:
                return CommandResult(full, 9, "", "connection timed out")
            domain, query_type = shlex.split(command)[2:4]
            if query_type == "SOA":
                source = self.transfer_source or self
                path = source.zone_paths.get(domain, f"/var/lib/named/master/{domain}.zone")
                data = source.files.get(path)
                soa = parse_zone_file(data.decode(), origin=domain).soa if data else None
                serial = soa.serial if soa else 2026112401
                return CommandResult(
                    full,
                    0,
                    f";; flags: qr aa; QUERY: 1, ANSWER: 1\n"
                    f"{domain}. 86400 IN SOA ns1.home.arpa. hostmaster.home.arpa. "
                    f"{serial} 10800 900 604800 86400\n",
                    "",
                )
            return CommandResult(full, 0, "ns.example.\n", "")

        return CommandResult(full, 0, "", "")

    def file_exists(self, remote_path: str) -> bool:
        return remote_path in self.files

    def is_dir(self, remote_path: str) -> bool:
        prefix = remote_path.rstrip("/") + "/"
        return any(k.startswith(prefix) for k in self.files)

    def read_bytes(self, remote_path: str) -> bytes:
        return self.files[remote_path]

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        self.files[remote_path] = data

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        prefix = remote_dir.rstrip("/") + "/"
        return sorted(k for k in self.files if k.startswith(prefix))

    def close(self) -> None:
        self.closed = True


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
                "primary": {"role": "primary", "host": "192.168.0.2", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "192.168.0.3", "use_sudo": True},
            },
        }
    )


def _build_sample(tmp_path: Path) -> None:
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            dhcp=DhcpServiceSettings(
                dynamic_pools=[
                    DynamicPoolDef(
                        start=ipaddress.IPv4Address("192.168.1.100"),
                        end=ipaddress.IPv4Address("192.168.1.200"),
                    )
                ]
            ),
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
    with patch(
        "victor.build.shutil.which",
        side_effect=lambda name: (
            f"/usr/sbin/{name}" if name in ("named-checkconf", "named-checkzone", "dhcpd") else None
        ),
    ):
        build_configs(
            _config(),
            base_dir=tmp_path,
            runner=lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, "OK\n", ""),
            now=datetime(2026, 11, 24, 19, 0, 0, tzinfo=UTC),
        )


def test_deploy_dry_run_never_freezes_or_modifies_servers(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = FakeDeployTransport(
            srv,
            files={
                "/etc/named.conf": b"// old named\n",
                "/etc/dhcpd.conf": b"# old dhcpd\n",
            },
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        dry_run=True,
        transport_factory=factory,
    )

    assert report.succeeded is True
    assert report.dry_run is True
    assert transports["primary"].files["/etc/named.conf"] == b"// old named\n"
    assert not any("rndc" in c for c in transports["primary"].commands)
    assert transports["primary"].closed and transports["secondary"].closed


def test_deploy_full_success_freezes_reverse_zones_and_splices_live_ddns(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"live-guest IN A 192.168.1.140\n"
        b"           IN DHCID ( AABBCCDD )\n"
    )
    live_rev = (
        b"$ORIGIN 1.168.192.in-addr.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"140 IN PTR live-guest.home.arpa.\n"
        b"    IN DHCID ( AABBCCDD )\n"
    )
    order: list[str] = []
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        order.append(srv.role)
        files = {
            "/etc/named.conf": b"// old\n",
            "/etc/dhcpd.conf": b"# old\n",
            "/etc/sysconfig/dhcpd": b'DHCPD_INTERFACE="eth0"\n',
        }
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
            files["/var/lib/named/master/1.168.192.in-addr.arpa.zone"] = live_rev
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
        now=datetime(2026, 11, 24, 19, 1, 0, tzinfo=UTC),
    )

    assert report.succeeded is True
    assert report.rolled_back is False
    assert order == ["secondary", "primary"]
    assert all(r.validated and r.swapped and r.reloaded for r in report.servers.values())
    # Secondary remote validation stage prepares var/lib/named/master and slave dirs.
    assert any(
        "var/lib/named/slave" in cmd and "named-checkconf -t" not in cmd
        for cmd in transports["secondary"].commands
    )

    # Verify both forward and reverse DDNS zones were frozen and thawed
    pri_cmds = transports["primary"].commands
    assert "sudo -n rndc freeze home.arpa" in pri_cmds
    assert "sudo -n rndc freeze 0.168.192.in-addr.arpa" in pri_cmds
    assert "sudo -n rndc freeze 1.168.192.in-addr.arpa" in pri_cmds
    assert "sudo -n rndc thaw 1.168.192.in-addr.arpa" in pri_cmds

    # Live DDNS records preserved in both forward and reverse zones
    assert b"live-guest" in transports["primary"].files["/var/lib/named/master/home.arpa.zone"]
    assert (
        b"140.1.168.192.in-addr.arpa."
        in transports["primary"].files["/var/lib/named/master/1.168.192.in-addr.arpa.zone"]
    )
    # Staging cleaned up
    assert not any(k.startswith("/tmp/victor-stage.") for k in transports["primary"].files)
    # Backup preserved
    assert "/var/backups/victor/20261124T190100Z/etc/named.conf" in transports["primary"].files


def test_deploy_skips_unchanged_servers(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    gen_dir = tmp_path / "generated"
    sec_files = {
        f"/{p.relative_to(gen_dir / 'secondary').as_posix()}": p.read_bytes()
        for p in (gen_dir / "secondary").rglob("*")
        if p.is_file()
    }
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = (
            dict(sec_files)
            if srv.role == "secondary"
            else {"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"}
        )
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(), base_dir=tmp_path, auto_approve=True, transport_factory=factory
    )
    assert report.succeeded is True
    assert report.servers["secondary"].skipped_unchanged is True
    assert not any("systemctl restart" in c for c in transports["secondary"].commands)
    assert report.servers["primary"].reloaded is True


def test_deploy_preflight_validation_failure_aborts_before_swap(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = FakeDeployTransport(
            srv,
            files={"/etc/named.conf": b"// original\n", "/etc/dhcpd.conf": b"# original\n"},
            fail_command_prefix="dhcpd -t" if srv.role == "secondary" else None,
        )
        transports[srv.role] = tr
        return tr

    with pytest.raises(DeployError, match="Remote dhcpd -t failed"):
        deploy_workspace(
            _config(),
            base_dir=tmp_path,
            auto_approve=True,
            transport_factory=factory,
        )

    assert transports["secondary"].files["/etc/named.conf"] == b"// original\n"
    assert transports["primary"].files["/etc/named.conf"] == b"// original\n"


def test_deploy_partial_swap_and_smoke_failure_rollback_with_refreeze_and_serial_bump(
    tmp_path: Path,
) -> None:
    _build_sample(tmp_path)
    old_zone = (
        b"; Generated by Victor - zone home.arpa (serial 2026112400)\n"
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112400 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    def factory_smoke(srv: ServerConfig) -> RemoteTransport:
        files = {
            "/etc/named.conf": b"// original named\n",
            "/etc/dhcpd.conf": b"# original dhcpd\n",
        }
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = old_zone
        tr = FakeDeployTransport(
            srv,
            files=files,
            fail_smoke_dig=(srv.role == "primary"),
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory_smoke,
    )

    assert report.succeeded is False
    assert report.rolled_back is True
    assert report.error is not None and "smoke test failed" in report.error
    assert transports["primary"].files["/etc/named.conf"] == b"// original named\n"
    assert transports["secondary"].files["/etc/dhcpd.conf"] == b"# original dhcpd\n"
    assert posixpath.join("/etc/named.d", "victor-zones.conf") not in transports["primary"].files

    # Verify rollback re-froze `home.arpa` before restoring and bumped SOA serial > deployed serial
    freeze_count = sum(
        1 for c in transports["primary"].commands if c == "sudo -n rndc freeze home.arpa"
    )
    thaw_count = sum(
        1 for c in transports["primary"].commands if c == "sudo -n rndc thaw home.arpa"
    )
    assert freeze_count == 2
    assert thaw_count == 2
    restored_zone = parse_zone_file(
        transports["primary"].files["/var/lib/named/master/home.arpa.zone"].decode("utf-8"),
        origin="home.arpa",
    )
    assert restored_zone.soa is not None
    assert restored_zone.soa.serial > 2026112401
    # Header comment must NOT be corrupted when bumping the SOA record serial (N1)
    restored_text = (
        transports["primary"].files["/var/lib/named/master/home.arpa.zone"].decode("utf-8")
    )
    assert "(serial 2026112400)" in restored_text

    # Also verify partial swap failure on 2nd file still rolls back the 1st swapped file!
    partial_transports: dict[str, FakeDeployTransport] = {}

    def factory_partial(srv: ServerConfig) -> RemoteTransport:
        tr = FakeDeployTransport(
            srv,
            files={"/etc/named.conf": b"// orig-1\n", "/etc/dhcpd.conf": b"# orig-2\n"},
            fail_on_swap_target="/etc/dhcpd.conf" if srv.role == "secondary" else None,
        )
        partial_transports[srv.role] = tr
        return tr

    partial_rep = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory_partial,
    )
    assert partial_rep.succeeded is False
    assert partial_rep.rolled_back is True
    assert partial_transports["secondary"].files["/etc/named.conf"] == b"// orig-1\n"


def test_deploy_refuses_tampered_or_missing_manifest(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    gen_dir = tmp_path / "generated"

    # Tamper generated file after build
    dhcp_file = gen_dir / "primary" / "etc" / "dhcpd.conf"
    dhcp_file.write_text("# tampered\n", encoding="utf-8")
    with pytest.raises(DeployError, match="SHA-256 mismatch"):
        deploy_workspace(_config(), base_dir=tmp_path, dry_run=True)

    # Mark validation_passed=False
    manifest_path = gen_dir / "build-manifest.json"
    manifest = BuildManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    manifest.validation_passed = False
    manifest_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    with pytest.raises(DeployError, match="--allow-unvalidated"):
        deploy_workspace(_config(), base_dir=tmp_path, dry_run=True)

    # Missing manifest
    manifest_path.unlink()
    with pytest.raises(DeployError, match=r"build-manifest\.json not found"):
        deploy_workspace(_config(), base_dir=tmp_path, dry_run=True)


def test_deploy_unvalidated_build_requires_explicit_flag_and_confirm_sees_spliced_diff(
    tmp_path: Path,
) -> None:
    inv = Inventory(
        network=NetworkInventory(subnet_cidr="192.168.0.0/23"),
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
    build_configs(_config(), base_dir=tmp_path, validate=False)

    with pytest.raises(DeployError, match="--allow-unvalidated"):
        deploy_workspace(_config(), base_dir=tmp_path, dry_run=True)

    # With allow_unvalidated=True, interactive confirm sees the live DDNS splice in the diff.
    seen_diffs: list[str] = []
    live_zone = (
        b"; Generated by Victor - zone home.arpa (serial 2026112450)\n"
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"live-client IN A 192.168.1.180\n"
        b"            IN DHCID ( AABB )\n"
    )

    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = {"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"}
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    def _confirm(diffs: list[Any]) -> bool:
        for d in diffs:
            seen_diffs.append(d.unified_diff)
        return True

    rep = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        allow_unvalidated=True,
        confirm_callback=_confirm,
        transport_factory=factory,
    )
    assert rep.succeeded is True
    assert any("live-client" in txt for txt in seen_diffs)


@pytest.mark.parametrize("already_existed", [False, True])
def test_deploy_rollback_and_cleanup_continue_after_timeout(
    tmp_path: Path, already_existed: bool
) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}
    zone_path = "/var/lib/named/master/home.arpa.zone"
    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 86400\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. (2026112400 3600 900 604800 86400)\n"
    )

    class _TimeoutRollbackTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            # Fail smoke test on primary, then raise TimeoutError on primary's rollback rndc freeze
            # and on lab.home.arpa cleanup thaw, verifying secondary still rolls back & others thaw.
            if (
                self.server.role == "primary"
                and command == "rndc freeze home.arpa"
                and any("systemctl restart" in c for c in self.commands)
            ):
                self.commands.append(f"TIMEOUT: {command}")
                raise TimeoutError("timed out waiting on rndc freeze")
            if (
                self.server.role == "primary"
                and command == "rndc thaw lab.home.arpa"
                and any("TIMEOUT:" in c for c in self.commands)
            ):
                self.commands.append(f"TIMEOUT: {command}")
                raise TimeoutError("timed out waiting on rndc thaw")
            return super().run(command, sudo=sudo)

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _TimeoutRollbackTransport(
            srv,
            files={
                "/etc/named.conf": b"// original named\n",
                "/etc/dhcpd.conf": b"# original dhcpd\n",
            },
            fail_smoke_dig=(srv.role == "primary"),
        )
        if already_existed and srv.role == "primary":
            tr.files[zone_path] = live_zone
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
    )

    assert report.succeeded is False
    # Primary rollback timed out (rolled_back=False), yet secondary STILL rolled back
    assert report.servers["secondary"].rolled_back is True
    assert transports["secondary"].files["/etc/named.conf"] == b"// original named\n"
    assert transports["primary"].files["/etc/named.conf"] == b"// original named\n"
    primary = transports["primary"]
    assert primary.files[zone_path] != live_zone
    assert sum("rndc thaw home.arpa" in c for c in primary.commands) == 1
    assert sum("rndc thaw 0.168.192.in-addr.arpa" in c for c in primary.commands) == 2
    assert any(
        f"Rollback left {zone_path} in place" in w for w in report.servers["primary"].warnings
    )
    assert any("timed out" in w for w in report.servers["primary"].warnings)
    assert transports["primary"].closed and transports["secondary"].closed


def test_deploy_aborts_on_backup_stat_timeout_without_losing_live_files(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    class _TimeoutBackupStatTransport(FakeDeployTransport):
        def file_exists(self, remote_path: str) -> bool:
            # Phase 1 and DDNS re-check pass; fail with TimeoutError once backup starts (mktemp).
            if self.server.role == "primary" and self.stage_counter > 0:
                raise TimeoutError("SFTP stat timed out during backup")
            return super().file_exists(remote_path)

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _TimeoutBackupStatTransport(
            srv,
            files={
                "/etc/named.conf": b"// original named\n",
                "/etc/dhcpd.conf": b"# original dhcpd\n",
            },
        )
        transports[srv.role] = tr
        return tr

    with pytest.raises(DeployError, match="before backup"):
        deploy_workspace(
            _config(),
            base_dir=tmp_path,
            auto_approve=True,
            transport_factory=factory,
        )

    # Live files untouched; frozen zones thawed, stage dir removed, transports closed.
    assert transports["primary"].files["/etc/named.conf"] == b"// original named\n"
    assert any("rndc thaw home.arpa" in c for c in transports["primary"].commands)
    assert any("rm -rf /tmp/victor-stage" in c for c in transports["primary"].commands)
    assert transports["primary"].closed and transports["secondary"].closed


def test_deploy_rollback_serial_bump_error_keeps_rolled_back_true_when_cp_succeeds(
    tmp_path: Path,
) -> None:
    _build_sample(tmp_path)
    live_zone = (
        b"; Generated by Victor - zone home.arpa (serial 2026112450)\n"
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    class _FailSerialBumpReadTransport(FakeDeployTransport):
        def read_bytes(self, remote_path: str) -> bytes:
            if remote_path.startswith("/var/backups/victor/") and remote_path.endswith(
                "home.arpa.zone"
            ):
                raise TimeoutError("backup SFTP read timed out")
            return super().read_bytes(remote_path)

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = {"/etc/named.conf": b"// old named\n", "/etc/dhcpd.conf": b"# old dhcpd\n"}
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
        tr = _FailSerialBumpReadTransport(srv, files=files, fail_smoke_dig=(srv.role == "primary"))
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
    )

    assert report.succeeded is False
    assert report.servers["primary"].rolled_back is True
    assert report.rolled_back is True
    assert transports["primary"].files["/var/lib/named/master/home.arpa.zone"] == live_zone
    assert any("falling back to cp" in w for w in report.servers["primary"].warnings)


def test_deploy_secondary_without_zone_files_creates_named_data_dirs_before_checkconf(
    tmp_path: Path,
) -> None:
    _build_sample(tmp_path)
    created_dirs: set[str] = set()

    class _StrictCheckconfSecondaryTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("mkdir -p "):
                head = command.split(" && ", maxsplit=1)[0]
                created_dirs.update(shlex.split(head)[2:])
            if command.startswith("named-checkconf -t "):
                tokens = shlex.split(command)
                stage_root = tokens[tokens.index("-t") + 1]
                expected_slave = posixpath.join(stage_root, "var/lib/named/slave")
                if expected_slave not in created_dirs:
                    return CommandResult(
                        command,
                        1,
                        "",
                        "change directory to '/var/lib/named' failed: file not found",
                    )
            return super().run(command, sudo=sudo)

    def factory(srv: ServerConfig) -> RemoteTransport:
        return _StrictCheckconfSecondaryTransport(
            srv,
            files={
                "/etc/named.conf": b"// old sec named\n",
                "/etc/dhcpd.conf": b"# old sec dhcpd\n",
            },
        )

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        server_filter="secondary",
        auto_approve=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert report.servers["secondary"].validated is True


def test_deploy_backs_up_primary_keys_and_smokes_extra_zones(tmp_path: Path) -> None:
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
                "primary": {"role": "primary", "host": "192.168.0.2", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "192.168.0.3", "use_sudo": True},
            },
        }
    )
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            extra_zones=[
                HypervisorZoneConfig(
                    domain="vmhost.lab.home.arpa",
                    subnets=["192.168.50.0/24"],
                    ddns_enabled=False,
                    delegated_from="lab.home.arpa",
                )
            ],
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
    build_configs(cfg, base_dir=tmp_path, validate=False)

    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = {
            "/etc/named.conf": b"// old named\n",
            "/etc/dhcpd.conf": b"# old dhcpd\n",
        }
        if srv.role == "primary":
            files["/var/lib/named/Khome.arpa.+013+12345.private"] = b"KEY"
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        cfg,
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert any("/keys" in c and "chmod 700" in c for c in transports["primary"].commands)
    assert any("/keys/" in c and "K*.private" in c for c in transports["primary"].commands)
    assert any(
        "dig @127.0.0.1 vmhost.lab.home.arpa SOA" in c for c in transports["primary"].commands
    )


def test_deploy_bumps_non_ddns_zone_serial_above_live(tmp_path: Path) -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa"],
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "192.168.0.3", "use_sudo": True},
            },
        }
    )
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            main_domain="home.arpa",
            lab_domain="lab.home.arpa",
            ddns_zones=["home.arpa"],
        ),
        hosts=[
            HostEntry(
                hostname="k3s-1",
                zone="lab",
                ip=ipaddress.IPv4Address("192.168.1.50"),
                mode="static",
                status="active",
            )
        ],
    )
    save_inventory(inv, tmp_path / "inventory")
    build_configs(cfg, base_dir=tmp_path, validate=False, explicit_serial=2026112405)

    # Live lab.home.arpa (non-DDNS) already has serial 2026112405 without k3s-1.
    live_lab = (
        b"; live\n$ORIGIN lab.home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112405 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files: dict[str, bytes] = {}
        if srv.role == "primary":
            files["/var/lib/named/master/lab.home.arpa.zone"] = live_lab
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        cfg,
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    deployed_lab = parse_zone_file(
        transports["primary"].files["/var/lib/named/master/lab.home.arpa.zone"].decode("utf-8"),
        origin="lab.home.arpa",
    )
    assert deployed_lab.soa is not None
    assert deployed_lab.soa.serial == 2026112406


def test_deploy_no_freeze_still_splices_preserves_serial_and_warns(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112490 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"laptop IN A 192.168.1.140\n"
        b"       IN DHCID ( AABBCC )\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files: dict[str, bytes] = {}
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        freeze_ddns=False,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert not any("rndc freeze" in c for c in transports["primary"].commands)
    assert any("DANGER (--no-freeze)" in w for w in report.servers["primary"].warnings)
    deployed = transports["primary"].files["/var/lib/named/master/home.arpa.zone"].decode("utf-8")
    assert "laptop" in deployed
    parsed = parse_zone_file(deployed, origin="home.arpa")
    assert parsed.soa is not None and parsed.soa.serial == 2026112491


def test_deploy_keyboard_interrupt_during_swap_rolls_back(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    class _CtrlCTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if (
                self.server.role == "primary"
                and command.startswith("systemctl reload-or-restart")
                and not self.rolled_back_once
            ):
                self.rolled_back_once = True
                raise KeyboardInterrupt()
            return super().run(command, sudo=sudo)

        rolled_back_once = False

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _CtrlCTransport(
            srv,
            files={
                "/etc/named.conf": f"// orig {srv.role}\n".encode(),
                "/etc/dhcpd.conf": f"# orig {srv.role}\n".encode(),
            },
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is False
    assert report.rolled_back is True
    assert report.error is not None and "KeyboardInterrupt" in report.error
    assert transports["primary"].files["/etc/named.conf"] == b"// orig primary\n"
    assert transports["secondary"].files["/etc/named.conf"] == b"// orig secondary\n"


def test_deploy_retries_secondary_smoke_and_stages_external_key_includes(
    tmp_path: Path,
) -> None:
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            dhcp=DhcpServiceSettings(
                ddns_key_name="dhcp-key",
                ddns_key_include="/etc/ddns.key",
            ),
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
    build_configs(_config(), base_dir=tmp_path, validate=False)

    sec_soa_calls = 0
    transports: dict[str, FakeDeployTransport] = {}

    class _RetryingSecondaryTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            nonlocal sec_soa_calls
            if (
                self.server.role == "secondary"
                and command.startswith("dig @127.0.0.1 ")
                and " SOA " in command
            ):
                sec_soa_calls += 1
                if sec_soa_calls <= 2:
                    result = super().run(command, sudo=sudo)
                    fields = result.stdout.splitlines()[1].split()
                    fields[6] = str(int(fields[6]) - 1)
                    return CommandResult(command, 0, ";; flags: qr aa;\n" + " ".join(fields), "")
            return super().run(command, sudo=sudo)

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _RetryingSecondaryTransport(
            srv,
            files={"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"},
        )
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert sec_soa_calls >= 3
    assert any("/etc/ddns.key" in cmd for cmd in transports["primary"].commands)


def test_deploy_rejects_stale_manifest_and_mktemp_failure(tmp_path: Path) -> None:
    _build_sample(tmp_path)

    # Modify config after build -> stale config hash detected.
    mutated_cfg = _config()
    mutated_cfg.network.main_domain = "changed.arpa"
    with pytest.raises(DeployError, match=r"Build manifest is stale: victor\.yaml changed"):
        deploy_workspace(mutated_cfg, base_dir=tmp_path, dry_run=True)

    # Modify inventory after build -> stale inventory hash detected.
    inv = load_inventory(tmp_path / "inventory")
    inv.hosts.append(
        HostEntry(
            hostname="added-later",
            zone="main",
            ip=ipaddress.IPv4Address("192.168.0.25"),
            mac="aa:bb:cc:dd:ee:25",
            mode="reserved",
            status="active",
        )
    )
    save_inventory(inv, tmp_path / "inventory")
    with pytest.raises(DeployError, match=r"Build manifest is stale: inventory/\*\.yaml changed"):
        deploy_workspace(_config(), base_dir=tmp_path, dry_run=True)

    # Restore clean build and verify mktemp failure raises DeployError (no predictable fallback).
    _build_sample(tmp_path)

    class _FailMktempTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("mktemp -d "):
                return CommandResult(command, 1, "", "mktemp failed")
            return super().run(command, sudo=sudo)

    with pytest.raises(DeployError, match="Failed to create remote staging directory"):
        deploy_workspace(
            _config(),
            base_dir=tmp_path,
            auto_approve=True,
            transport_factory=lambda s: _FailMktempTransport(
                s, files={"/etc/named.conf": b"// old\n"}
            ),
        )


def test_deploy_unique_remote_id_and_backup_retention_pruning(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    same_now = datetime(2026, 11, 25, 9, 0, 0, tzinfo=UTC)
    transports: dict[str, FakeDeployTransport] = {}

    class _RetentionTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("ls -1 /var/backups/victor"):
                return CommandResult(
                    command,
                    0,
                    "20261120T000000Z\n20261124T000000Z\n20261125T090000Z\n20261125T090000Z-2\n",
                    "",
                )
            return super().run(command, sudo=sudo)

    def factory(srv: ServerConfig) -> RemoteTransport:
        files: dict[str, bytes] = {
            "/etc/named.conf": b"// old\n",
            "/var/backups/victor/20261125T090000Z/etc/named.conf": b"// existing same-sec\n",
        }
        tr = _RetentionTransport(srv, files=files)
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        backup_retention=2,
        transport_factory=factory,
        now=same_now,
    )
    assert report.succeeded is True
    assert report.deploy_id == "20261125T090000Z-2"
    pri_cmds = transports["primary"].commands
    assert any("rm -rf /var/backups/victor/20261120T000000Z" in c for c in pri_cmds)
    assert any("rm -rf /var/backups/victor/20261124T000000Z" in c for c in pri_cmds)
    assert not any("rm -rf /var/backups/victor/20261125T090000Z-2" in c for c in pri_cmds)


def test_deploy_pruning_failure_does_not_rollback_and_discovery_does_not_stale_manifest(
    tmp_path: Path,
) -> None:
    _build_sample(tmp_path)

    # Discovery churn (last_seen, active->offline, pending dynamic host) keeps manifest valid.
    inv = load_inventory(tmp_path / "inventory")
    inv.hosts[0].status = "offline"
    inv.hosts[0].last_seen = "2026-11-25T09:00:00+00:00"
    inv.hosts.append(
        HostEntry(
            hostname="guest-phone",
            zone="main",
            ip=ipaddress.IPv4Address("192.168.1.120"),
            mac="aa:bb:cc:dd:ee:99",
            mode="dynamic",
            status="pending",
            source="discover",
        )
    )
    save_inventory(inv, tmp_path / "inventory")

    class _PruneErrorTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("ls -1 /var/backups/victor"):
                raise OSError("Simulated timeout during backup retention listing")
            return super().run(command, sudo=sudo)

    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _PruneErrorTransport(
            srv,
            files={"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"},
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert report.rolled_back is False
    assert any("List old deploy backups error" in w for w in report.servers["primary"].warnings)


def test_deploy_pruning_ctrl_c_and_posix_sh_key_backup_loop(tmp_path: Path) -> None:
    _build_sample(tmp_path)

    class _CtrlCPruneTransport(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command.startswith("ls -1 /var/backups/victor"):
                raise KeyboardInterrupt()
            return super().run(command, sudo=sudo)

    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = _CtrlCPruneTransport(
            srv,
            files={"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"},
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    assert report.rolled_back is False
    assert any(
        "Backup pruning interrupted" in w for r in report.servers.values() for w in r.warnings
    )

    # Verify the exact generated key-backup shell loop under real POSIX /bin/sh:
    # (1) Succeeds cleanly when trailing entries like /etc/rndc.key are missing.
    data_dir = tmp_path / "named_data"
    inc_dir = tmp_path / "named_inc"
    bak_dir = tmp_path / "bak_keys"
    data_dir.mkdir()
    inc_dir.mkdir()
    bak_dir.mkdir()
    (data_dir / "Khome.arpa.+013+11111.private").write_text("PRIV", encoding="utf-8")
    missing_rndc = tmp_path / "no-rndc.key"

    cmd = (
        f"for f in {shlex.quote(str(data_dir))}/K*.private {shlex.quote(str(inc_dir))}/*.key "
        f"{shlex.quote(str(missing_rndc))}; do "
        f'[ -e "$f" ] || continue; cp -p "$f" {shlex.quote(str(bak_dir))}/ || exit 1; done; true'
    )
    ok_res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, check=False)
    assert ok_res.returncode == 0
    assert (bak_dir / "Khome.arpa.+013+11111.private").read_text(encoding="utf-8") == "PRIV"

    # (2) Exits non-zero cleanly if copying an existing key fails (e.g., unwritable dest dir).
    bad_dest = tmp_path / "missing_dest"
    fail_cmd = (
        f"for f in {shlex.quote(str(data_dir))}/K*.private {shlex.quote(str(missing_rndc))}; do "
        f'[ -e "$f" ] || continue; cp -p "$f" {shlex.quote(str(bad_dest))}/ || exit 1; done; true'
    )
    bad_res = subprocess.run(["sh", "-c", fail_cmd], capture_output=True, text=True, check=False)
    assert bad_res.returncode != 0


def test_deploy_preserves_live_ddns_records_from_zone_include(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    live_named = b'options { directory "/srv/named-custom"; };\n'
    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 2026112495 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b'$INCLUDE "ddns-extra.inc"\n'
    )
    live_inc = b"guest-dyn IN A 192.168.1.155\n          IN DHCID ( AABBDD )\n"
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files: dict[str, bytes] = {}
        if srv.role == "primary":
            files["/etc/named.conf"] = live_named
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
            files["/srv/named-custom/ddns-extra.inc"] = live_inc
        tr = FakeDeployTransport(srv, files=files)
        transports[srv.role] = tr
        if srv.role == "primary":
            transports["secondary"].transfer_source = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert report.succeeded is True
    deployed = transports["primary"].files["/var/lib/named/master/home.arpa.zone"].decode("utf-8")
    assert "guest-dyn.home.arpa." in deployed
    assert "192.168.1.155" in deployed


@pytest.mark.parametrize("interrupted", [False, True])
def test_deploy_thaws_previously_frozen_zone_when_later_freeze_fails(
    tmp_path: Path, interrupted: bool
) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    class FailingFreeze(FakeDeployTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command == "rndc freeze lab.home.arpa":
                if interrupted:
                    raise KeyboardInterrupt()
                return CommandResult(command, 1, "", "permission denied")
            return super().run(command, sudo=sudo)

    def factory(server: ServerConfig) -> RemoteTransport:
        tr = FailingFreeze(server)
        transports[server.role] = tr
        return tr

    with pytest.raises(KeyboardInterrupt if interrupted else DeployError):
        deploy_workspace(_config(), base_dir=tmp_path, auto_approve=True, transport_factory=factory)

    primary = transports["primary"]
    assert "sudo -n rndc freeze home.arpa" in primary.commands
    assert "sudo -n rndc thaw home.arpa" in primary.commands
    assert all(tr.closed for tr in transports.values())
    assert all("/etc/named.conf" not in tr.files for tr in transports.values())


def test_deploy_releases_owned_locks_on_contention(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    def factory(server: ServerConfig) -> RemoteTransport:
        transport = FakeDeployTransport(
            server,
            fail_command_prefix=(
                "mkdir -p /var/backups/victor && mkdir " if server.role == "primary" else None
            ),
        )
        transports[server.role] = transport
        return transport

    with pytest.raises(DeployError, match="Could not acquire deploy lock"):
        deploy_workspace(_config(), base_dir=tmp_path, auto_approve=True, transport_factory=factory)

    assert any(
        "rmdir /var/backups/victor/.deploy-lock" in c for c in transports["secondary"].commands
    )
    assert not any("rmdir " in c for c in transports["primary"].commands)
    assert all(tr.closed for tr in transports.values())
    assert all(not tr.files for tr in transports.values())


def test_deploy_freezes_and_splices_zones_kept_under_their_live_file_names(
    tmp_path: Path,
) -> None:
    """Zones whose file is not `<origin>.zone` (as named.conf names it) are still frozen,
    re-read after the freeze, spliced, and serial-bumped above live."""
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            zones={
                "main": ZoneSettings(name="home.arpa", file="master/home.arpa"),
                "1.168.192.in-addr.arpa": ZoneSettings(
                    name="1.168.192.in-addr.arpa", file="/var/lib/named/master/db.192.168.1"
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
            )
        ],
    )
    save_inventory(inv, tmp_path / "inventory")
    manifest = build_configs(
        _config(),
        base_dir=tmp_path,
        validate=False,
        now=datetime(2026, 11, 24, 19, 0, 0, tzinfo=UTC),
    )
    assert manifest.zone_files["/var/lib/named/master/home.arpa"] == "home.arpa"
    assert manifest.zone_files["/var/lib/named/master/db.192.168.1"] == "1.168.192.in-addr.arpa"

    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2099010101 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"live-guest IN A 192.168.1.140\n"
        b"           IN DHCID ( AABBCCDD )\n"
    )
    live_rev = (
        b"$ORIGIN 1.168.192.in-addr.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"140 IN PTR live-guest.home.arpa.\n"
        b"    IN DHCID ( AABBCCDD )\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = {"/etc/named.conf": b"// old\n", "/etc/dhcpd.conf": b"# old\n"}
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa"] = live_zone
            files["/var/lib/named/master/db.192.168.1"] = live_rev
        tr = FakeDeployTransport(srv, files=files)
        tr.zone_paths = {origin: path for path, origin in manifest.zone_files.items()}
        transports[srv.role] = tr
        if srv.role == "primary" and "secondary" in transports:
            transports["secondary"].transfer_source = tr
        return tr

    preview = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        dry_run=True,
        allow_unvalidated=True,
        transport_factory=factory,
    )
    assert preview.succeeded is True
    by_path = {d.remote_path: d.unified_diff for d in preview.diffs if d.server == "primary"}
    # Dry-run splices live DHCID-backed records and keeps the serial above live.
    assert "+live-guest" in by_path["/var/lib/named/master/home.arpa"].replace(" ", "")
    assert "2099010102" in by_path["/var/lib/named/master/home.arpa"]
    assert not any("rndc" in c for c in transports["primary"].commands)

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        allow_unvalidated=True,
        transport_factory=factory,
        now=datetime(2026, 11, 24, 19, 1, 0, tzinfo=UTC),
    )
    assert report.succeeded is True, report.error
    pri = transports["primary"]
    assert "sudo -n rndc freeze home.arpa" in pri.commands
    assert "sudo -n rndc freeze 1.168.192.in-addr.arpa" in pri.commands
    assert "sudo -n rndc thaw home.arpa" in pri.commands
    # Remote named-checkzone ran on the zone under its live file name.
    assert any(
        "named-checkzone" in c and "master/home.arpa" in c and "home.arpa.zone" not in c
        for c in pri.commands
    )
    deployed = pri.files["/var/lib/named/master/home.arpa"]
    assert b"live-guest" in deployed
    assert parse_zone_file(deployed.decode(), origin="home.arpa").soa.serial > 2099010101  # type: ignore[union-attr]
    assert b"140.1.168.192.in-addr.arpa." in pri.files["/var/lib/named/master/db.192.168.1"]
    assert "/var/lib/named/master/home.arpa.zone" not in pri.files
