"""Unit tests for the Victor Day-0 CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from victor import __version__
from victor.cli import ToolCheck, app

runner = CliRunner()


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert f"victor {__version__}" in result.stdout


def test_help_shows_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "audit" in result.stdout
    assert "build" in result.stdout
    assert "deploy" in result.stdout
    assert "discover" in result.stdout
    assert "doctor" in result.stdout
    assert "host" in result.stdout
    assert "import" in result.stdout
    assert "init" in result.stdout
    assert "pull" in result.stdout
    assert "room" in result.stdout
    assert "version" in result.stdout


def test_doctor_succeeds_when_required_tools_exist(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_checks = [
        ToolCheck(name="git", required=True, path="/usr/bin/git", version="git version 2.40"),
        ToolCheck(name="ssh", required=True, path="/usr/bin/ssh", version="OpenSSH_9.0"),
        ToolCheck(name="docker", required=False, path=None, version=None),
    ]
    monkeypatch.setattr("victor.cli.check_local_tools", lambda: fake_checks)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "git" in result.stdout
    assert "NOT FOUND" in result.stdout


def test_doctor_fails_when_required_tool_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_checks = [
        ToolCheck(name="git", required=True, path=None, version=None),
        ToolCheck(name="ssh", required=True, path="/usr/bin/ssh", version="OpenSSH_9.0"),
    ]
    monkeypatch.setattr("victor.cli.check_local_tools", lambda: fake_checks)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "MISSING" in result.stdout


def test_doctor_checks_ssh_connectivity_when_config_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from victor.transport import CommandResult

    cfg = tmp_path / "victor.yaml"
    cfg.write_text(
        "version: 1\nservers:\n  primary:\n    role: primary\n    host: 192.168.0.2\n",
        encoding="utf-8",
    )

    class _FakeSsh:
        def __init__(self, server: object, *, timeout: float = 5.0) -> None:
            pass

        def run(self, command: str, *, sudo: bool = False) -> CommandResult:
            return CommandResult(command, 0, "homelab-primary\n", "")

        def close(self) -> None:
            pass

    fake_checks = [
        ToolCheck(name="git", required=True, path="/usr/bin/git", version="git 2.40"),
        ToolCheck(name="ssh", required=True, path="/usr/bin/ssh", version="OpenSSH_9.0"),
    ]
    monkeypatch.setattr("victor.cli.check_local_tools", lambda: fake_checks)
    monkeypatch.setattr("victor.cli.ParamikoTransport", _FakeSsh)

    result = runner.invoke(app, ["doctor", "--config", str(cfg)])
    assert result.exit_code == 0
    assert "homelab-primary" in result.stdout


def test_init_creates_workspace_and_respects_existing_config(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "victor.yaml").exists()
    assert (tmp_path / "victor.example.yaml").exists()
    assert (tmp_path / ".gitignore").exists()
    assert "*.key" in (tmp_path / ".gitignore").read_text(encoding="utf-8")
    assert (tmp_path / "snapshots" / ".gitkeep").exists()

    (tmp_path / "victor.yaml").write_text("custom: true\n", encoding="utf-8")
    second = runner.invoke(app, ["init", str(tmp_path)])
    assert second.exit_code == 0
    assert (tmp_path / "victor.yaml").read_text(encoding="utf-8") == "custom: true\n"


def test_pull_fails_gracefully_with_missing_config(tmp_path: Path) -> None:
    result = runner.invoke(app, ["pull", "--config", str(tmp_path / "missing.yaml")])
    assert result.exit_code == 1
    assert "Config error" in result.stdout


def test_audit_fails_gracefully_without_snapshot(tmp_path: Path) -> None:
    runner.invoke(app, ["init", str(tmp_path)])
    result = runner.invoke(app, ["audit", "--config", str(tmp_path / "victor.yaml")])
    assert result.exit_code == 1
    assert "Snapshot error" in result.stdout


def test_audit_cli_json_output_and_exit_code(tmp_path: Path) -> None:
    import json

    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(
        """version: 1
network:
  subnet_cidr: 192.168.0.0/23
  main_domain: home.arpa
  lab_domain: lab.home.arpa
  ddns_zones: [home.arpa]
servers:
  primary:
    role: primary
    host: 192.168.0.2
""",
        encoding="utf-8",
    )
    snap_id = "20261124T180000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "var" / "lib" / "named" / "master").mkdir(parents=True)
    (files / "etc" / "named.conf").write_text(
        """options {
    directory "/var/lib/named";
    forwarders { 127.0.0.1 port 5353; };
    forward only;
};
zone "home.arpa" { type master; file "master/home.arpa.zone"; allow-update { key "k"; }; };
zone "lab.home.arpa" { type master; file "master/lab.home.arpa.zone"; };
""",
        encoding="utf-8",
    )
    zone_txt = (
        "@ IN SOA ns1.home.arpa. admin.home.arpa. ( 2026112401 3H 15M 1W 1D )\n"
        "  IN NS ns1.home.arpa.\n"
        "ns1 IN A 192.168.0.2\n"
    )
    (files / "var" / "lib" / "named" / "master" / "home.arpa.zone").write_text(
        zone_txt, encoding="utf-8"
    )
    (files / "var" / "lib" / "named" / "master" / "lab.home.arpa.zone").write_text(
        zone_txt, encoding="utf-8"
    )
    (files / "etc" / "dhcpd.conf").write_text(
        "ddns-update-style interim;\nsubnet 192.168.0.0 netmask 255.255.254.0 {}\n",
        encoding="utf-8",
    )

    res = runner.invoke(app, ["audit", "--config", str(cfg_path), "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["snapshot_id"] == snap_id
    assert any(f["severity"] == "pass" for f in payload["findings"])


def test_cli_import_room_and_host_workflow(tmp_path: Path) -> None:
    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(
        """version: 1
network:
  subnet_cidr: 192.168.0.0/23
  main_domain: home.arpa
  lab_domain: lab.home.arpa
servers:
  primary:
    role: primary
    host: 192.168.0.2
""",
        encoding="utf-8",
    )
    snap_id = "20261124T183500Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    files = snaps / snap_id / "primary" / "files"
    (files / "etc").mkdir(parents=True)
    (files / "etc" / "named.conf").write_text(
        'options { directory "/var/lib/named"; };\n', encoding="utf-8"
    )
    (files / "etc" / "dhcpd.conf").write_text(
        "subnet 192.168.0.0 netmask 255.255.254.0 {}\n", encoding="utf-8"
    )

    imp = runner.invoke(app, ["import", "--config", str(cfg_path)])
    assert imp.exit_code == 0
    assert (tmp_path / "inventory" / "hosts.yaml").is_file()

    r_add = runner.invoke(
        app,
        ["room", "add", "office", "192.168.0.20", "192.168.0.29", "--config", str(cfg_path)],
    )
    assert r_add.exit_code == 0

    h_add = runner.invoke(
        app,
        [
            "host",
            "add",
            "laptop",
            "--mac",
            "aa:bb:cc:dd:ee:77",
            "--room",
            "office",
            "--config",
            str(cfg_path),
        ],
    )
    assert h_add.exit_code == 0
    assert "192.168.0.20" in h_add.stdout

    r_list = runner.invoke(app, ["room", "list", "--config", str(cfg_path)])
    assert r_list.exit_code == 0
    assert "office" in r_list.stdout

    h_retire = runner.invoke(app, ["host", "retire", "laptop", "--config", str(cfg_path)])
    assert h_retire.exit_code == 0
    assert "Retired host" in h_retire.stdout

    # Seed neighbor table in snapshot and test `victor discover --json`
    diag = snaps / snap_id / "primary" / "diagnostics"
    diag.mkdir(parents=True, exist_ok=True)
    (diag / "neighbors.json").write_text(
        '[{"dst": "192.168.0.99", "lladdr": "aa:bb:cc:dd:ee:99", "state": ["REACHABLE"]}]',
        encoding="utf-8",
    )
    disc = runner.invoke(app, ["discover", "--config", str(cfg_path), "--json"])
    assert disc.exit_code == 0
    assert '"action": "new_pending"' in disc.stdout

    built = runner.invoke(app, ["build", "--config", str(cfg_path), "--json"])
    assert built.exit_code == 0
    assert '"self.named_conf"' in built.stdout
    assert (tmp_path / "generated" / "primary" / "etc" / "dhcpd.conf").is_file()

    dep_missing = runner.invoke(
        app,
        ["deploy", "--config", str(cfg_path), "--generated", str(tmp_path / "no-gen")],
    )
    assert dep_missing.exit_code == 1
    assert "Deploy failed" in dep_missing.stdout
