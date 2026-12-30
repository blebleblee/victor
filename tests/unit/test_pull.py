"""Unit tests for safe SSH config pulling and rndc freeze/thaw handling."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import paramiko

from victor.config import ServerConfig, VictorConfig
from victor.pull import backup_dnssec_keys, pull_snapshots
from victor.transport import CommandResult, RemoteTransport


class FakeTransport(RemoteTransport):
    """In-memory mock of RemoteTransport for deterministic pull tests."""

    def __init__(
        self,
        *,
        files: dict[str, bytes],
        dirs: dict[str, list[str]],
        fail_read_paths: set[str] | None = None,
        use_sudo: bool = True,
    ) -> None:
        self.files = files
        self.dirs = dirs
        self.fail_read_paths = fail_read_paths or set()
        self.use_sudo = use_sudo
        self.commands: list[str] = []
        self.closed = False

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        recorded = f"sudo -n {command}" if (sudo and self.use_sudo) else command
        self.commands.append(recorded)
        if command.startswith("ip -j neigh"):
            payload = '[{"dst":"192.168.0.50","lladdr":"aa:bb:cc:dd:ee:ff"}]'
            return CommandResult(recorded, 0, payload, "")
        if command.startswith("ss -tulnp"):
            return CommandResult(recorded, 0, "udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:*\n", "")
        if command.startswith("named -v"):
            return CommandResult(recorded, 0, "BIND 9.18.28 (Extended Support Version)\n", "")
        if command.startswith("dhcpd --version"):
            return CommandResult(recorded, 0, "", "isc-dhcpd-4.4.3\n")
        if command.startswith("systemctl is-active"):
            return CommandResult(recorded, 0, "active\nactive\n", "")
        return CommandResult(recorded, 0, "", "")

    def file_exists(self, remote_path: str) -> bool:
        return remote_path in self.files

    def is_dir(self, remote_path: str) -> bool:
        return remote_path in self.dirs

    def read_bytes(self, remote_path: str) -> bytes:
        if remote_path in self.fail_read_paths:
            raise OSError("Simulated SFTP permission error")
        return self.files[remote_path]

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        self.files[remote_path] = data

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        return list(self.dirs.get(remote_dir, []))

    def close(self) -> None:
        self.closed = True


def _sample_config() -> VictorConfig:
    return VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
            },
            "servers": {
                "primary": {"role": "primary", "host": "primary.home.arpa", "use_sudo": True},
                "secondary": {"role": "secondary", "host": "nuc.home.arpa", "use_sudo": True},
            },
        }
    )


def test_pull_freezes_and_thaws_ddns_zones_and_skips_secrets(tmp_path: Path) -> None:
    transports: dict[str, FakeTransport] = {}

    def factory(server: ServerConfig) -> RemoteTransport:
        if server.role == "primary":
            tr = FakeTransport(
                files={
                    "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                    "/etc/named.d/rndc.key": b"SECRET_KEY_DO_NOT_PULL",
                    "/var/lib/named/master/home.arpa.zone": b"$ORIGIN home.arpa.\n",
                    "/var/lib/named/master/home.arpa.zone.jnl": b"\x00\x01binary",
                    "/etc/dhcpd.conf": b"subnet 192.168.0.0 netmask 255.255.254.0 {}\n",
                    "/etc/sysconfig/dhcpd": b'DHCPD_INTERFACE="eth0"\n',
                    "/var/lib/dhcp/var/lib/dhcp/db/dhcpd.leases": b"lease 192.168.0.100 {}\n",
                },
                dirs={
                    "/etc/named.d": ["/etc/named.d/rndc.key"],
                    "/var/lib/named": [
                        "/var/lib/named/master/home.arpa.zone",
                        "/var/lib/named/master/home.arpa.zone.jnl",
                    ],
                },
            )
        else:
            tr = FakeTransport(
                files={
                    "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                    "/etc/dhcpd.conf": b'failover peer "homelab" {}\n',
                    "/etc/sysconfig/dhcpd": b'DHCPD_INTERFACE="eth0"\n',
                    "/var/lib/dhcp/db/dhcpd.leases": b"lease 192.168.0.101 {}\n",
                },
                dirs={"/etc/named.d": [], "/var/lib/named": []},
            )
        transports[server.role] = tr
        return tr

    fixed_now = datetime(2026, 11, 24, 18, 0, 0, tzinfo=UTC)
    manifest = pull_snapshots(
        _sample_config(),
        base_dir=tmp_path,
        transport_factory=factory,
        now=fixed_now,
    )

    assert manifest.snapshot_id == "20261124T180000Z"
    latest_text = (tmp_path / "snapshots" / "LATEST").read_text(encoding="utf-8").strip()
    assert latest_text == "20261124T180000Z"

    primary_cmds = transports["primary"].commands
    assert primary_cmds[0] == "sudo -n rndc freeze home.arpa"
    assert primary_cmds[1] == "sudo -n rndc freeze lab.home.arpa"
    assert primary_cmds[-2] == "sudo -n rndc thaw lab.home.arpa"
    assert primary_cmds[-1] == "sudo -n rndc thaw home.arpa"

    # Secondary should never freeze/thaw DDNS zones.
    assert not any("rndc" in cmd for cmd in transports["secondary"].commands)

    # Secret keys and binary journals must not be pulled.
    primary_remote_paths = {f.remote_path for f in manifest.servers["primary"].files}
    assert "/etc/named.d/rndc.key" not in primary_remote_paths
    assert "/var/lib/named/master/home.arpa.zone.jnl" not in primary_remote_paths
    assert "/var/lib/dhcp/var/lib/dhcp/db/dhcpd.leases" in primary_remote_paths

    # Verify SHA-256 integrity for pulled zone file.
    zone_entry = next(
        f for f in manifest.servers["primary"].files if f.remote_path.endswith("home.arpa.zone")
    )
    zone_disk = tmp_path / "snapshots" / "20261124T180000Z" / zone_entry.local_rel_path
    assert hashlib.sha256(zone_disk.read_bytes()).hexdigest() == zone_entry.sha256

    # Diagnostics saved.
    diag_dir = tmp_path / "snapshots" / "20261124T180000Z" / "primary" / "diagnostics"
    assert (diag_dir / "neighbors.json").exists()
    assert (diag_dir / "sockets.txt").exists()
    assert transports["primary"].closed
    assert transports["secondary"].closed


def test_pull_always_thaws_even_when_file_read_fails(tmp_path: Path) -> None:
    captured: list[FakeTransport] = []

    def factory(server: ServerConfig) -> RemoteTransport:
        tr = FakeTransport(
            files={"/etc/named.conf": b"bad"},
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            fail_read_paths={"/etc/named.conf"},
            use_sudo=server.use_sudo,
        )
        captured.append(tr)
        return tr

    cfg = VictorConfig.model_validate(
        {
            "network": {"ddns_zones": ["home.arpa"]},
            "servers": {"primary": {"role": "primary", "host": "p1", "use_sudo": False}},
        }
    )

    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    assert "rndc freeze home.arpa" in captured[0].commands
    assert "rndc thaw home.arpa" in captured[0].commands
    assert any("Could not read /etc/named.conf" in w for w in manifest.servers["primary"].warnings)


def test_pull_redacts_inline_secrets_and_skips_tsig_files(tmp_path: Path) -> None:
    def factory(server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                "/etc/named.d/ddns-tsig.conf": b"secret_stuff",
                "/etc/dhcpd.conf": (
                    b"# old: secret OLDCOMMENTEDKEY==;\n"
                    b'key "dhcp-key" {\n'
                    b"    algorithm hmac-sha256;\n"
                    b'    secret "SUPERSECRET123";\n'
                    b"};\n"
                    b'key "a" { secret "X1"; }; key "b" { secret "X2"; };\n'
                    b'key "unquoted-key" {\n'
                    b"    algorithm hmac-sha256;\n"
                    b"    secret pRP5FapUNquotedKey==;\n"
                    b"};\n"
                ),
            },
            dirs={"/etc/named.d": ["/etc/named.d/ddns-tsig.conf"], "/var/lib/named": []},
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap = manifest.servers["primary"]

    assert all("tsig" not in f.remote_path for f in snap.files)
    dhcp_entry = next(f for f in snap.files if f.remote_path == "/etc/dhcpd.conf")
    saved_dhcp = (
        tmp_path / "snapshots" / manifest.snapshot_id / dhcp_entry.local_rel_path
    ).read_text(encoding="utf-8")
    assert "OLDCOMMENTEDKEY==" not in saved_dhcp
    assert "SUPERSECRET123" not in saved_dhcp
    assert "X1" not in saved_dhcp and "X2" not in saved_dhcp
    assert "pRP5FapUNquotedKey==" not in saved_dhcp
    assert saved_dhcp.count("<REDACTED_BY_VICTOR>") == 5
    assert any("Redacted 5 inline secret" in w for w in snap.warnings)


def test_pull_thaw_cleanup_continues_after_ssh_exception(tmp_path: Path) -> None:
    class _SSHExThawTransport(FakeTransport):
        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            if command == "rndc thaw lab.home.arpa":
                self.commands.append(f"EXC: {command}")
                raise paramiko.SSHException("SSH session not active")
            return super().run(command, sudo=sudo)

    captured: list[FakeTransport] = []

    def factory(server: ServerConfig) -> RemoteTransport:
        tr = _SSHExThawTransport(
            files={"/etc/named.conf": b'options { directory "/var/lib/named"; };\n'},
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            use_sudo=False,
        )
        captured.append(tr)
        return tr

    cfg = VictorConfig.model_validate(
        {
            "network": {"ddns_zones": ["home.arpa", "lab.home.arpa"]},
            "servers": {"primary": {"role": "primary", "host": "p1", "use_sudo": False}},
        }
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap = manifest.servers["primary"]

    assert "EXC: rndc thaw lab.home.arpa" in captured[0].commands
    assert "rndc thaw home.arpa" in captured[0].commands
    assert any("Failed to thaw zone 'lab.home.arpa'" in w for w in snap.warnings)
    assert captured[0].closed is True


def test_pull_handles_stat_timeout_per_file_and_per_server(tmp_path: Path) -> None:
    # Part 1: Per-file file_exists TimeoutError warns and keeps pulling remaining files & servers.
    class _FileStatTimeoutTransport(FakeTransport):
        def file_exists(self, remote_path: str) -> bool:
            if remote_path == "/etc/dhcpd.conf":
                raise TimeoutError("sftp stat timed out")
            return super().file_exists(remote_path)

    transports_1: dict[str, FakeTransport] = {}

    def factory_file_err(server: ServerConfig) -> RemoteTransport:
        tr_cls = _FileStatTimeoutTransport if server.role == "primary" else FakeTransport
        tr = tr_cls(
            files={
                "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                "/etc/dhcpd.conf": b"subnet 192.168.0.0 netmask 255.255.254.0 {}\n",
            },
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            use_sudo=False,
        )
        transports_1[server.role] = tr
        return tr

    manifest_1 = pull_snapshots(
        _sample_config(), base_dir=tmp_path, transport_factory=factory_file_err
    )
    assert manifest_1.servers["primary"].error is None
    assert manifest_1.servers["primary"].failed_files == ["/etc/dhcpd.conf"]
    assert any(
        "Could not read /etc/dhcpd.conf" in w for w in manifest_1.servers["primary"].warnings
    )
    assert any(f.remote_path == "/etc/named.conf" for f in manifest_1.servers["primary"].files)
    assert len(manifest_1.servers["secondary"].files) == 2
    assert (tmp_path / "snapshots" / manifest_1.snapshot_id / "manifest.json").is_file()
    assert not (tmp_path / "snapshots" / "LATEST").exists()

    # Part 2: Server-level stat/listing failure on primary still pulls secondary cleanly.
    class _ServerListTimeoutTransport(FakeTransport):
        def list_files_recursive(self, remote_dir: str) -> list[str]:
            raise TimeoutError(f"timed out listing {remote_dir}")

    sub_dir = tmp_path / "per_server"

    def factory_srv_err(server: ServerConfig) -> RemoteTransport:
        if server.role == "primary":
            return _ServerListTimeoutTransport(files={}, dirs={}, use_sudo=False)
        return FakeTransport(
            files={"/etc/named.conf": b"// sec named\n"},
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            use_sudo=False,
        )

    manifest_2 = pull_snapshots(
        _sample_config(), base_dir=sub_dir, transport_factory=factory_srv_err
    )
    assert manifest_2.servers["primary"].error is not None
    assert any(
        "Pull failed for server 'primary'" in w for w in manifest_2.servers["primary"].warnings
    )
    assert manifest_2.servers["secondary"].error is None
    assert any(f.remote_path == "/etc/named.conf" for f in manifest_2.servers["secondary"].files)
    assert (sub_dir / "snapshots" / manifest_2.snapshot_id / "manifest.json").is_file()
    assert not (sub_dir / "snapshots" / "LATEST").exists()

    # With allow_partial=True, LATEST advances to the partial snapshot.
    manifest_partial = pull_snapshots(
        _sample_config(),
        base_dir=sub_dir,
        allow_partial=True,
        transport_factory=factory_srv_err,
    )
    assert (sub_dir / "snapshots" / "LATEST").read_text(encoding="utf-8").strip() == (
        manifest_partial.snapshot_id
    )


def test_pull_follows_dhcpd_includes_and_skips_dnssec_private_artifacts(tmp_path: Path) -> None:
    def factory(server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                "/etc/dhcpd.conf": (
                    b'include "/etc/rndc.key";\n'
                    b'include "/etc/dhcpd.static";\n'
                    b"subnet 192.168.0.0 netmask 255.255.254.0 {}\n"
                ),
                "/etc/dhcpd.static": (
                    b'key "inc-secret" { secret "SHOULD_BE_REDACTED"; };\n'
                    b"host nas {\n"
                    b"  hardware ethernet aa:bb:cc:dd:ee:10;\n"
                    b"  fixed-address 192.168.0.10;\n"
                    b"}\n"
                ),
                "/etc/rndc.key": b'secret "DO_NOT_PULL";\n',
                "/var/lib/named/example.home": b"$TTL 1D\n",
                "/var/lib/named/example.home.signed": b"signed-data",
                "/var/lib/named/example.home.jbk": b"jbk-data",
                "/var/lib/named/Kexample.home.+013+12345.private": b"PRIVATE_KEY_MATERIAL",
                "/var/lib/named/Kexample.home.+013+12345.state": b"state-data",
            },
            dirs={
                "/etc/named.d": [],
                "/var/lib/named": [
                    "/var/lib/named/example.home",
                    "/var/lib/named/example.home.signed",
                    "/var/lib/named/example.home.jbk",
                    "/var/lib/named/Kexample.home.+013+12345.private",
                    "/var/lib/named/Kexample.home.+013+12345.state",
                ],
            },
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap = manifest.servers["primary"]
    pulled_paths = {f.remote_path for f in snap.files}

    # DHCP include pulled and redacted; rndc.key and DNSSEC private/signed files skipped.
    assert "/etc/dhcpd.static" in pulled_paths
    assert "/var/lib/named/example.home" in pulled_paths
    for forbidden in (
        "/etc/rndc.key",
        "/var/lib/named/example.home.signed",
        "/var/lib/named/example.home.jbk",
        "/var/lib/named/Kexample.home.+013+12345.private",
        "/var/lib/named/Kexample.home.+013+12345.state",
    ):
        assert forbidden not in pulled_paths

    static_entry = next(f for f in snap.files if f.remote_path == "/etc/dhcpd.static")
    static_text = (
        tmp_path / "snapshots" / manifest.snapshot_id / static_entry.local_rel_path
    ).read_text(encoding="utf-8")
    assert "SHOULD_BE_REDACTED" not in static_text
    assert "<REDACTED_BY_VICTOR>" in static_text
    assert "host nas" in static_text
    assert any("Skipped 1 DNSSEC private key file(s)" in w for w in snap.warnings)


def test_backup_dnssec_keys_off_git_and_workspace_warning(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    outside_dir = tmp_path / "off-git-backups"

    remote_files = {
        "/etc/rndc.key": b"RNDC-SECRET",
        "/etc/named.d/ddns.key": b"TSIG-SECRET",
        "/var/lib/named/Khome.arpa.+013+11111.private": b"PRIVATE-KEY",
        "/var/lib/named/Khome.arpa.+013+11111.key": b"PUBLIC-KEY",
        "/var/lib/named/Khome.arpa.+013+11111.state": b"STATE-DATA",
        "/var/lib/named/dsset-home.arpa.": b"DSSET-DATA",
        "/var/lib/named/home.arpa.zone": b"$TTL 1D\n",
    }

    def factory(_srv: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files=remote_files,
            dirs={
                "/etc/named.d": ["/etc/named.d/ddns.key"],
                "/var/lib/named": [
                    "/var/lib/named/Khome.arpa.+013+11111.private",
                    "/var/lib/named/Khome.arpa.+013+11111.key",
                    "/var/lib/named/Khome.arpa.+013+11111.state",
                    "/var/lib/named/dsset-home.arpa.",
                    "/var/lib/named/home.arpa.zone",
                ],
            },
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    res = backup_dnssec_keys(
        cfg,
        base_dir=repo_dir,
        output_dir=outside_dir,
        transport_factory=factory,
        now=datetime(2026, 11, 25, 8, 0, 0, tzinfo=UTC),
    )
    assert res.files_saved == 6
    assert res.warnings == []
    assert (res.backup_dir.stat().st_mode & 0o777) == 0o700
    saved_priv = (
        res.backup_dir / "primary" / "var" / "lib" / "named" / "Khome.arpa.+013+11111.private"
    )
    assert saved_priv.read_bytes() == b"PRIVATE-KEY"
    assert (saved_priv.stat().st_mode & 0o777) == 0o600
    dirs = [d for d in res.backup_dir.rglob("*") if d.is_dir()]
    assert dirs and all((d.stat().st_mode & 0o777) == 0o700 for d in dirs)
    assert not (res.backup_dir / "primary" / "var" / "lib" / "named" / "home.arpa.zone").exists()

    inside_res = backup_dnssec_keys(
        cfg,
        base_dir=repo_dir,
        output_dir=repo_dir / "unsafe-keys",
        transport_factory=factory,
    )
    assert any("do NOT commit private keys to Git" in w for w in inside_res.warnings)


def test_pull_follows_named_conf_includes_outside_named_include_dir(tmp_path: Path) -> None:
    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": (
                    b'options { directory "/var/lib/named"; };\n'
                    b'include "/etc/named.conf.include";\n'
                    b'include "/etc/ddns.key";\n'
                ),
                "/etc/named.conf.include": (
                    b'zone "extra.arpa" IN {\n'
                    b"  type master;\n"
                    b'  file "/var/lib/custom-zones/extra.arpa.zone";\n'
                    b"};\n"
                ),
                "/var/lib/custom-zones/extra.arpa.zone": b"$TTL 1D\n",
                "/etc/ddns.key": b'secret "TOPSECRET";\n',
            },
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    pulled_paths = {f.remote_path for f in manifest.servers["primary"].files}
    assert "/etc/named.conf.include" in pulled_paths
    assert "/var/lib/custom-zones/extra.arpa.zone" in pulled_paths
    assert "/etc/ddns.key" not in pulled_paths


def test_same_second_pull_and_key_backup_allocate_unique_dirs(tmp_path: Path) -> None:
    same_now = datetime(2026, 11, 25, 9, 0, 0, tzinfo=UTC)

    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
                "/etc/rndc.key": b"SECRET\n",
            },
            dirs={"/etc/named.d": [], "/var/lib/named": []},
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    snap1 = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory, now=same_now)
    snap2 = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory, now=same_now)
    assert snap1.snapshot_id == "20261125T090000Z"
    assert snap2.snapshot_id == "20261125T090000Z-2"

    key_out = tmp_path / "ext-keys"
    kb1 = backup_dnssec_keys(
        cfg, base_dir=tmp_path, output_dir=key_out, transport_factory=factory, now=same_now
    )
    kb2 = backup_dnssec_keys(
        cfg, base_dir=tmp_path, output_dir=key_out, transport_factory=factory, now=same_now
    )
    assert kb1.backup_id == "20261125T090000Z"
    assert kb2.backup_id == "20261125T090000Z-2"


def test_pull_redacts_all_named_includes_and_uses_root_directory(tmp_path: Path) -> None:
    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": (
                    b'options { directory "/etc/bind"; };\n'
                    b'include "/etc/named.conf.include";\n'
                    b'include "/etc/named.keys";\n'
                    b'include "/etc/bind/keys.inc";\n'
                ),
                "/etc/named.conf.include": (
                    b'key "inc-tsig" { secret "LEAKED_INCLUDE"; };\n'
                    b'zone "custom.arpa" { type master; file "master/custom.arpa.zone"; };\n'
                ),
                "/etc/named.keys": b'key "k1" { secret "LEAKED_KEYS"; };\n',
                "/etc/bind/keys.inc": b'key "k2" { secret "LEAKED_INC"; };\n',
                "/etc/bind/master/custom.arpa.zone": b"$TTL 1D\n",
            },
            dirs={"/etc/named.d": [], "/etc/bind": []},
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {
            "servers": {
                "primary": {
                    "role": "primary",
                    "host": "192.168.0.2",
                    "paths": {"named_data_dir": "/etc/bind"},
                }
            }
        }
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap = manifest.servers["primary"]
    by_remote = {
        f.remote_path: (tmp_path / "snapshots" / manifest.snapshot_id / f.local_rel_path).read_text(
            encoding="utf-8"
        )
        for f in snap.files
    }
    assert "/etc/bind/master/custom.arpa.zone" in by_remote
    for inc_path, leaked in (
        ("/etc/named.conf.include", "LEAKED_INCLUDE"),
        ("/etc/named.keys", "LEAKED_KEYS"),
        ("/etc/bind/keys.inc", "LEAKED_INC"),
    ):
        assert inc_path in by_remote
        assert leaked not in by_remote[inc_path]
        assert "<REDACTED_BY_VICTOR>" in by_remote[inc_path]


def test_pull_redacts_secrets_regardless_of_include_queue_order(tmp_path: Path) -> None:
    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": (
                    b'options { directory "/var/lib/named"; };\n'
                    b'include "/etc/named.conf.include";\n'
                ),
                "/etc/named.conf.include": b'include "/var/lib/named/ddns.keys";\n',
                "/var/lib/named/ddns.keys": b'key "ddns" { secret "QUEUE_ORDER_LEAK"; };\n',
                "/var/lib/named/stray.keys": b'key "stray" { secret "STRAY_LEAK"; };\n',
                "/var/lib/named/home.arpa.zone": b'$TTL 1D\ntxt IN TXT "keep"\n',
            },
            dirs={
                "/etc/named.d": [],
                "/var/lib/named": [
                    "/var/lib/named/ddns.keys",
                    "/var/lib/named/stray.keys",
                    "/var/lib/named/home.arpa.zone",
                ],
            },
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap = manifest.servers["primary"]
    by_remote = {
        f.remote_path: (tmp_path / "snapshots" / manifest.snapshot_id / f.local_rel_path).read_text(
            encoding="utf-8"
        )
        for f in snap.files
    }
    assert "QUEUE_ORDER_LEAK" not in by_remote["/var/lib/named/ddns.keys"]
    assert "<REDACTED_BY_VICTOR>" in by_remote["/var/lib/named/ddns.keys"]
    assert "STRAY_LEAK" not in by_remote["/var/lib/named/stray.keys"]
    assert "<REDACTED_BY_VICTOR>" in by_remote["/var/lib/named/stray.keys"]


def test_pull_random_include_and_listing_orders_never_leak_secrets(tmp_path: Path) -> None:
    import random

    rng = random.Random(20261125)
    for trial in range(15):
        trial_dir = tmp_path / f"trial-{trial}"
        secret_tokens = [f"SEC_{trial}_{i}_QUOTED" for i in range(4)] + [
            f"SEC_{trial}_{i}_BARE" for i in range(4)
        ]
        all_paths = [
            "/etc/named.conf.include",
            "/etc/named.d/extra.inc",
            "/etc/named.d/sub.conf",
            "/var/lib/named/ddns.keys",
            "/var/lib/named/stray.keys",
            "/etc/bind/keys.inc",
            "/etc/dhcpd.static",
            "/etc/dhcpd.extra.inc",
        ]
        shuffled_targets = list(all_paths)
        rng.shuffle(shuffled_targets)

        files: dict[str, bytes] = {
            "/etc/named.conf": (
                b'options { directory "/var/lib/named"; };\n'
                + b"".join(f'include "{p}";\n'.encode() for p in shuffled_targets[:3])
            ),
            "/etc/dhcpd.conf": (
                b"subnet 192.168.0.0 netmask 255.255.254.0 {}\n"
                + b"".join(f'include "{p}";\n'.encode() for p in shuffled_targets[3:5])
            ),
            "/var/lib/named/home.arpa.zone": b'$TTL 1D\nhost1 IN TXT "keep"\n',
        }
        for idx, path in enumerate(all_paths):
            q_tok = secret_tokens[idx % 4]
            b_tok = secret_tokens[4 + (idx % 4)]
            next_inc = f'include "{shuffled_targets[(idx + 1) % len(shuffled_targets)]}";\n'
            files[path] = (
                next_inc.encode()
                + f'key "k{idx}" {{ secret "{q_tok}"; }};\n'.encode()
                + f"key bare{idx} {{ secret {b_tok}; }};\n".encode()
            )

        named_d_list = [p for p in all_paths if p.startswith("/etc/named.d/")]
        named_data_list = [p for p in all_paths if p.startswith("/var/lib/named/")] + [
            "/var/lib/named/home.arpa.zone"
        ]
        rng.shuffle(named_d_list)
        rng.shuffle(named_data_list)

        def _factory(
            _srv: ServerConfig,
            *,
            f_map: dict[str, bytes] = files,
            d_named: list[str] = named_d_list,
            d_data: list[str] = named_data_list,
        ) -> RemoteTransport:
            return FakeTransport(
                files=f_map,
                dirs={"/etc/named.d": d_named, "/var/lib/named": d_data},
                use_sudo=False,
            )

        cfg = VictorConfig.model_validate(
            {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
        )
        manifest = pull_snapshots(cfg, base_dir=trial_dir, transport_factory=_factory)
        snap = manifest.servers["primary"]
        assert not snap.failed_files
        for f in snap.files:
            raw = (trial_dir / "snapshots" / manifest.snapshot_id / f.local_rel_path).read_bytes()
            for tok in secret_tokens:
                assert tok.encode("utf-8") not in raw, f"Leaked {tok} in {f.remote_path}"


def test_redact_preserves_utf16_and_non_utf8_bytes(tmp_path: Path) -> None:
    utf16_payload = 'key "u16" { secret "UTF16_SECRET"; };\n'.encode("utf-16")
    latin1_payload = (
        b'# comment with non-utf8 bytes: \xe9\xfc\nkey "l1" { secret "LATIN1_SECRET"; };\n'
    )

    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": (
                    b'options { directory "/var/lib/named"; };\n'
                    b'include "/etc/named.d/u16.conf";\n'
                    b'include "/etc/named.d/latin1.conf";\n'
                ),
                "/etc/named.d/u16.conf": utf16_payload,
                "/etc/named.d/latin1.conf": latin1_payload,
            },
            dirs={
                "/etc/named.d": ["/etc/named.d/u16.conf", "/etc/named.d/latin1.conf"],
                "/var/lib/named": [],
            },
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap_dir = tmp_path / "snapshots" / manifest.snapshot_id / "primary" / "files"

    saved_u16 = (snap_dir / "etc" / "named.d" / "u16.conf").read_bytes()
    decoded_u16 = saved_u16.decode("utf-16")
    assert "UTF16_SECRET" not in decoded_u16
    assert "<REDACTED_BY_VICTOR>" in decoded_u16

    saved_l1 = (snap_dir / "etc" / "named.d" / "latin1.conf").read_bytes()
    assert b"\xe9\xfc" in saved_l1
    assert b"LATIN1_SECRET" not in saved_l1
    assert b"<REDACTED_BY_VICTOR>" in saved_l1


def test_pull_follows_nested_zone_file_includes(tmp_path: Path) -> None:
    def factory(_server: ServerConfig) -> RemoteTransport:
        return FakeTransport(
            files={
                "/etc/named.conf": (
                    b'options { directory "/var/lib/named"; };\n'
                    b'zone "home.arpa" { type master; file "master/home.arpa.zone"; };\n'
                ),
                "/var/lib/named/master/home.arpa.zone": (
                    b"$TTL 1D\n"
                    b"@ IN SOA ns1 admin ( 2026112501 3H 15M 1W 1D )\n"
                    b"  IN NS ns1\n"
                    b'$INCLUDE "/etc/bind/records.inc"\n'
                ),
                "/etc/bind/records.inc": (
                    b'svc IN A 192.168.0.60\nnote IN TXT "secret foo;"\n$INCLUDE "nested.inc"\n'
                ),
                "/etc/bind/nested.inc": b'leaf IN TXT "pulled"\n',
            },
            dirs={
                "/etc/named.d": [],
                "/var/lib/named": ["/var/lib/named/master/home.arpa.zone"],
            },
            use_sudo=False,
        )

    cfg = VictorConfig.model_validate(
        {"servers": {"primary": {"role": "primary", "host": "192.168.0.2"}}}
    )
    manifest = pull_snapshots(cfg, base_dir=tmp_path, transport_factory=factory)
    snap_dir = tmp_path / "snapshots" / manifest.snapshot_id / "primary" / "files"
    records_inc = snap_dir / "etc" / "bind" / "records.inc"
    assert records_inc.is_file()
    assert 'note IN TXT "secret foo;"' in records_inc.read_text(encoding="utf-8")
    assert (snap_dir / "etc" / "bind" / "nested.inc").is_file()


def test_pull_freezes_every_zone_the_live_named_conf_makes_dynamic(tmp_path: Path) -> None:
    """box's layout: zones keep their live file names and every zone accepts updates."""
    named = b"""options { directory "/var/lib/named"; };
include "/etc/rndc.key";
include "/etc/named.d/zones.conf";
zone "home.arpa" in { type master; file "master/home.arpa";
    allow-update { key rndc-key; }; inline-signing yes; };
zone "lab.home.arpa" in { type master; file "master/lab.home.arpa";
    allow-update { key rndc-key; }; };
zone "labone.lab.home.arpa" in { type master; file "master/labone.lab.home.arpa";
    allow-update { key rndc-key; }; dnssec-policy "p"; inline-signing yes; };
zone "signed.home.arpa" in { type master; file "master/signed.home.arpa";
    dnssec-policy "p"; inline-signing yes; };
zone "static.home.arpa" in { type master; file "master/static.home.arpa";
    allow-update { none; }; };
"""
    zones_inc = b"""zone "0.168.192.in-addr.arpa" in { type master; file "master/db.192.168.0";
    update-policy { grant rndc-key zonesub ANY; }; };
"""
    zone_paths = [
        "/var/lib/named/master/home.arpa",
        "/var/lib/named/master/lab.home.arpa",
        "/var/lib/named/master/labone.lab.home.arpa",
        "/var/lib/named/master/signed.home.arpa",
        "/var/lib/named/master/static.home.arpa",
        "/var/lib/named/master/db.192.168.0",
    ]
    transports: dict[str, FakeTransport] = {}

    def factory(server: ServerConfig) -> RemoteTransport:
        files = {
            "/etc/named.conf": b'options { directory "/var/lib/named"; };\n',
            "/etc/dhcpd.conf": b"\n",
        }
        if server.role == "primary":
            files["/etc/named.conf"] = named
            files["/etc/named.d/zones.conf"] = zones_inc
            files["/etc/rndc.key"] = b'key "rndc-key" { secret "SECRET"; };\n'
            for path in zone_paths:
                files[path] = b"$TTL 1D\n"
        tr = FakeTransport(
            files=files,
            dirs={"/etc/named.d": ["/etc/named.d/zones.conf"], "/var/lib/named": []},
        )
        tr.fail_read_paths = {"/etc/rndc.key"}  # never read key material to find zones
        transports[server.role] = tr
        return tr

    manifest = pull_snapshots(
        _sample_config(),
        base_dir=tmp_path,
        transport_factory=factory,
        now=datetime(2026, 12, 11, 7, 0, 0, tzinfo=UTC),
    )

    pri = transports["primary"].commands
    freezes = [c.removeprefix("sudo -n rndc freeze ") for c in pri if "rndc freeze" in c]
    thaws = [c.removeprefix("sudo -n rndc thaw ") for c in pri if "rndc thaw" in c]
    assert freezes == [
        "home.arpa",
        "lab.home.arpa",
        "0.168.192.in-addr.arpa",  # from the include, which comes first in named.conf
        "labone.lab.home.arpa",
    ]
    assert pri[: len(freezes)] == [f"sudo -n rndc freeze {z}" for z in freezes]
    assert thaws == list(reversed(freezes))
    assert manifest.servers["primary"].frozen_zones == freezes
    assert not any("rndc" in c for c in transports["secondary"].commands)
    pulled = {f.remote_path for f in manifest.servers["primary"].files}
    assert set(zone_paths) <= pulled
    assert "/etc/rndc.key" not in pulled
