"""Unit tests for atomic SSH deployment, DDNS freeze/thaw, and auto-rollback."""

from __future__ import annotations

import ipaddress
import posixpath
import shlex
from datetime import UTC, datetime
from pathlib import Path

import pytest

from victor.build import build_configs
from victor.config import ServerConfig, VictorConfig
from victor.deploy import DeployError, deploy_workspace
from victor.inventory import (
    DhcpServiceSettings,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    save_inventory,
)
from victor.transport import CommandResult, RemoteTransport


class FakeDeployTransport(RemoteTransport):
    """In-memory SSH/SFTP simulator supporting backup, staging, swap, and rollback."""

    def __init__(
        self,
        server: ServerConfig,
        *,
        files: dict[str, bytes] | None = None,
        fail_command_prefix: str | None = None,
        fail_smoke_dig: bool = False,
    ) -> None:
        self.server = server
        self.files: dict[str, bytes] = dict(files or {})
        self.fail_command_prefix = fail_command_prefix
        self.fail_smoke_dig = fail_smoke_dig
        self.commands: list[str] = []
        self.closed = False

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        full = f"sudo -n {command}" if (sudo and self.server.use_sudo) else command
        self.commands.append(full)

        if self.fail_command_prefix and command.startswith(self.fail_command_prefix):
            return CommandResult(full, 1, "", f"Simulated failure for {command}")

        # Handle `mkdir -p <dir> && cp [-p] <src> <dst>`
        if " && cp " in command:
            _, cp_part = command.split(" && ", maxsplit=1)
            tokens = shlex.split(cp_part)
            # cp -p src dst  OR  cp src dst
            src, dst = tokens[-2], tokens[-1]
            if src not in self.files:
                return CommandResult(full, 1, "", f"Missing source {src}")
            self.files[dst] = self.files[src]
            return CommandResult(full, 0, "", "")

        if command.startswith("cp -p "):
            tokens = shlex.split(command)
            src, dst = tokens[-2], tokens[-1]
            if src not in self.files:
                return CommandResult(full, 1, "", f"Missing backup {src}")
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
            return CommandResult(
                full,
                0,
                "ns1.home.arpa. hostmaster.home.arpa. 2026112401 10800 900 604800 86400\n",
                "",
            )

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
    build_configs(
        _config(),
        base_dir=tmp_path,
        now=datetime(2026, 11, 24, 19, 0, 0, tzinfo=UTC),
    )


def test_deploy_dry_run_does_not_modify_servers_and_splices_live_ddns(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    live_zone = (
        b"$ORIGIN home.arpa.\n$TTL 1D\n"
        b"@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112450 3H 15M 1W 1D )\n"
        b"  IN NS ns1.home.arpa.\n"
        b"live-guest IN A 192.168.1.140\n"
        b"           IN DHCID ( AABBCCDD )\n"
    )
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        files = {
            "/etc/named.conf": b"// old named\n",
            "/etc/dhcpd.conf": b"# old dhcpd\n",
        }
        if srv.role == "primary":
            files["/var/lib/named/master/home.arpa.zone"] = live_zone
        tr = FakeDeployTransport(srv, files=files)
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
    assert any(d.changed and "live-guest" in d.unified_diff for d in report.diffs)
    assert transports["primary"].files["/etc/named.conf"] == b"// old named\n"
    assert any("rndc freeze home.arpa" in c for c in transports["primary"].commands)
    assert any("rndc thaw home.arpa" in c for c in transports["primary"].commands)
    assert transports["primary"].closed and transports["secondary"].closed


def test_deploy_full_success_secondary_then_primary(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    order: list[str] = []
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        order.append(srv.role)
        tr = FakeDeployTransport(
            srv,
            files={
                "/etc/named.conf": b"// old\n",
                "/etc/dhcpd.conf": b"# old\n",
                "/etc/sysconfig/dhcpd": b'DHCPD_INTERFACE="eth0"\n',
            },
        )
        transports[srv.role] = tr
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
    assert b"Generated by Victor" in transports["primary"].files["/etc/named.conf"]
    assert b"Generated by Victor" in transports["secondary"].files["/etc/dhcpd.conf"]
    # Staging dir cleaned up
    assert not any(k.startswith("/tmp/victor-stage-") for k in transports["primary"].files)
    # Backup preserved
    assert "/var/backups/victor/20261124T190100Z/etc/named.conf" in transports["primary"].files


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
    assert any("rndc thaw home.arpa" in c for c in transports["primary"].commands)


def test_deploy_smoke_test_failure_triggers_automatic_rollback(tmp_path: Path) -> None:
    _build_sample(tmp_path)
    transports: dict[str, FakeDeployTransport] = {}

    def factory(srv: ServerConfig) -> RemoteTransport:
        tr = FakeDeployTransport(
            srv,
            files={
                "/etc/named.conf": b"// original named\n",
                "/etc/dhcpd.conf": b"# original dhcpd\n",
            },
            fail_smoke_dig=(srv.role == "primary"),
        )
        transports[srv.role] = tr
        return tr

    report = deploy_workspace(
        _config(),
        base_dir=tmp_path,
        auto_approve=True,
        transport_factory=factory,
    )

    assert report.succeeded is False
    assert report.rolled_back is True
    assert report.error is not None and "smoke test failed" in report.error
    # Both servers rolled back to original configs and newly created victor-zones.conf removed
    assert transports["primary"].files["/etc/named.conf"] == b"// original named\n"
    assert transports["secondary"].files["/etc/dhcpd.conf"] == b"# original dhcpd\n"
    assert posixpath.join("/etc/named.d", "victor-zones.conf") not in transports["primary"].files
