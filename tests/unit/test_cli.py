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


def test_version_option() -> None:
    for flag in ("--version", "-V"):
        result = runner.invoke(app, [flag])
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


def test_cli_extra_zone_room_and_host_skips_server_ips(tmp_path: Path) -> None:
    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(
        """version: 1
network:
  subnet_cidr: 192.168.0.0/23
  main_domain: home.arpa
  lab_domain: lab.home.arpa
  extra_zones:
    - domain: vmhost.lab.home.arpa
      subnets:
        - 192.168.50.0/24
servers:
  primary:
    role: primary
    host: 192.168.0.2
""",
        encoding="utf-8",
    )
    inv_dir = tmp_path / "inventory"
    inv_dir.mkdir()
    (inv_dir / "network.yaml").write_text(
        """subnet_cidr: 192.168.0.0/23
gateway: 192.168.0.1
main_domain: home.arpa
lab_domain: lab.home.arpa
extra_zones:
  - domain: vmhost.lab.home.arpa
    subnets:
      - 192.168.50.0/24
""",
        encoding="utf-8",
    )
    (inv_dir / "rooms.yaml").write_text("rooms: {}\n", encoding="utf-8")
    (inv_dir / "hosts.yaml").write_text("hosts: []\n", encoding="utf-8")

    vm_room = runner.invoke(
        app,
        [
            "room",
            "add",
            "vms",
            "192.168.50.10",
            "192.168.50.20",
            "--zone",
            "vmhost.lab.home.arpa",
            "--config",
            str(cfg_path),
        ],
    )
    assert vm_room.exit_code == 0

    vm_host = runner.invoke(
        app,
        [
            "host",
            "add",
            "vm1",
            "--zone",
            "vmhost.lab.home.arpa",
            "--mode",
            "static",
            "--config",
            str(cfg_path),
        ],
    )
    assert vm_host.exit_code == 0
    assert "192.168.50.1" in vm_host.stdout

    main_host = runner.invoke(
        app,
        ["host", "add", "srv-extra", "--mode", "static", "--config", str(cfg_path)],
    )
    assert main_host.exit_code == 0
    # 192.168.0.1 is gateway and 192.168.0.2 is victor.yaml primary server IP.
    assert "192.168.0.3" in main_host.stdout

    dep_missing = runner.invoke(
        app,
        ["deploy", "--config", str(cfg_path), "--generated", str(tmp_path / "no-gen")],
    )
    assert dep_missing.exit_code == 1
    assert "Deploy failed" in dep_missing.stdout


def test_cli_pull_audit_build_and_deploy_table_and_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from victor.audit import AuditFinding, AuditReport
    from victor.build import BuildManifest, GeneratedFileInfo, ValidationCheckResult
    from victor.deploy import DeployReport, FileDiff, ServerDeployResult, SmokeCheckResult
    from victor.pull import PulledFile, PullManifest, ServerSnapshot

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

    # doctor SSH failure + missing config
    class _FailSsh:
        def __init__(self, server: object, *, timeout: float = 5.0) -> None:
            raise OSError("connection refused")

    monkeypatch.setattr("victor.cli.check_local_tools", lambda: [])
    monkeypatch.setattr("victor.cli.ParamikoTransport", _FailSsh)
    doc_fail = runner.invoke(app, ["doctor", "--config", str(cfg_path)])
    assert doc_fail.exit_code == 1
    assert "FAIL" in doc_fail.stdout
    assert runner.invoke(app, ["doctor", "--config", str(tmp_path / "no.yaml")]).exit_code == 1

    # pull: unknown server + happy path with --commit + git commit error
    assert (
        runner.invoke(app, ["pull", "--config", str(cfg_path), "--server", "nope"]).exit_code == 1
    )

    fake_pull = PullManifest(
        snapshot_id="20261124T200000Z",
        created_at="2026-11-24T20:00:00+00:00",
        servers={
            "primary": ServerSnapshot(
                server_name="primary",
                role="primary",
                host="192.168.0.2",
                frozen_zones=["home.arpa"],
                files=[
                    PulledFile(
                        remote_path="/etc/named.conf",
                        local_rel_path="primary/files/etc/named.conf",
                        sha256="abc",
                        size_bytes=10,
                    )
                ],
                warnings=["Minor warning"],
            )
        },
    )
    monkeypatch.setattr("victor.cli.pull_snapshots", lambda *a, **kw: fake_pull)
    git_calls: list[list[str]] = []

    def _ok_git(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        git_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("victor.cli.subprocess.run", _ok_git)
    pull_ok = runner.invoke(app, ["pull", "--config", str(cfg_path), "--commit"])
    assert pull_ok.exit_code == 0
    assert "Committed" in pull_ok.stdout
    assert len(git_calls) == 2

    def _fail_git(*a: object, **kw: object) -> None:
        raise subprocess.CalledProcessError(1, "git")

    monkeypatch.setattr("victor.cli.subprocess.run", _fail_git)
    assert runner.invoke(app, ["pull", "--config", str(cfg_path), "--commit"]).exit_code == 1

    # Partial server failure exits 1 without --allow-partial and succeeds with it.
    partial_pull = PullManifest(
        snapshot_id="20261124T200500Z",
        created_at="2026-11-24T20:05:00+00:00",
        servers={
            "primary": ServerSnapshot(
                server_name="primary",
                role="primary",
                host="192.168.0.2",
                error="timed out",
                warnings=["Pull failed for server 'primary': timed out"],
            ),
            "secondary": ServerSnapshot(
                server_name="secondary",
                role="secondary",
                host="192.168.0.3",
                files=[],
            ),
        },
    )
    monkeypatch.setattr("victor.cli.pull_snapshots", lambda *a, **kw: partial_pull)
    monkeypatch.setattr("victor.cli.subprocess.run", _ok_git)
    git_calls.clear()
    partial_fail = runner.invoke(app, ["pull", "--config", str(cfg_path), "--commit"])
    assert partial_fail.exit_code == 1
    assert "--allow-partial" in partial_fail.stdout
    assert git_calls == []
    partial_ok = runner.invoke(
        app, ["pull", "--config", str(cfg_path), "--allow-partial", "--commit"]
    )
    assert partial_ok.exit_code == 0
    assert len(git_calls) == 2

    def _fail_pull(*a: object, **kw: object) -> None:
        raise OSError("ssh down")

    monkeypatch.setattr("victor.cli.pull_snapshots", _fail_pull)
    assert runner.invoke(app, ["pull", "--config", str(cfg_path)]).exit_code == 1

    # audit: Rich table + --strict fails on warn
    fake_audit = AuditReport(
        snapshot_id="20261124T200000Z",
        findings=[
            AuditFinding(
                check_id="c1",
                category="bind",
                severity="warn",
                server="primary",
                title="Sample warn",
                detail="Check detail",
                remediation="Do fix",
            )
        ],
    )
    monkeypatch.setattr("victor.cli.audit_workspace", lambda *a, **kw: fake_audit)
    assert runner.invoke(app, ["audit", "--config", str(cfg_path)]).exit_code == 0
    strict_res = runner.invoke(app, ["audit", "--config", str(cfg_path), "--strict"])
    assert strict_res.exit_code == 1
    assert "Do fix" in strict_res.stdout

    # build: Rich table + error
    fake_manifest = BuildManifest(
        built_at="2026-11-24T20:00:00+00:00",
        files=[
            GeneratedFileInfo(
                server="primary",
                remote_path="/etc/named.conf",
                local_rel_path="primary/etc/named.conf",
                sha256="0123456789abcdef",
            )
        ],
        validations=[
            ValidationCheckResult(
                name="self.named_conf",
                server="primary",
                backend="self",
                status="pass",
                detail="OK",
            )
        ],
        warnings=["Build warn"],
    )
    monkeypatch.setattr("victor.cli.build_configs", lambda *a, **kw: fake_manifest)
    b_res = runner.invoke(app, ["build", "--config", str(cfg_path)])
    assert b_res.exit_code == 0
    assert "Build Validations" in b_res.stdout

    # deploy: unknown server + dry-run table + aborted + failed rollback exit 1
    assert (
        runner.invoke(app, ["deploy", "--config", str(cfg_path), "--server", "nope"]).exit_code == 1
    )

    fake_deploy_ok = DeployReport(
        deploy_id="20261124T200000Z",
        dry_run=True,
        succeeded=True,
        diffs=[
            FileDiff(
                server="primary",
                remote_path="/etc/named.conf",
                changed=True,
                unified_diff="--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n",
            )
        ],
        servers={
            "primary": ServerDeployResult(
                server="primary",
                role="primary",
                files_changed=1,
                validated=True,
                swapped=True,
                reloaded=True,
                smoke_checks=[
                    SmokeCheckResult(server="primary", check="dig", passed=True, detail="ok")
                ],
            )
        },
    )
    monkeypatch.setattr("victor.cli.deploy_workspace", lambda *a, **kw: fake_deploy_ok)
    d_dry = runner.invoke(app, ["deploy", "--config", str(cfg_path), "--dry-run"])
    assert d_dry.exit_code == 0
    assert "Victor Deploy" in d_dry.stdout

    fake_deploy_abort = DeployReport(
        deploy_id="20261124T200000Z",
        aborted=True,
        succeeded=False,
        error="Smoke failed",
        servers={
            "primary": ServerDeployResult(
                server="primary",
                role="primary",
                rolled_back=True,
                warnings=["warn1"],
            )
        },
    )
    monkeypatch.setattr("victor.cli.deploy_workspace", lambda *a, **kw: fake_deploy_abort)
    d_abort = runner.invoke(app, ["deploy", "--config", str(cfg_path), "--yes"])
    assert d_abort.exit_code == 1
    assert "cancelled" in d_abort.stdout


def test_cli_room_host_and_discover_subcommands(tmp_path: Path) -> None:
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
    inv_dir = tmp_path / "inventory"
    inv_dir.mkdir(parents=True)
    (inv_dir / "network.yaml").write_text(
        "version: 1\nsubnet_cidr: 192.168.0.0/23\n", encoding="utf-8"
    )
    (inv_dir / "rooms.yaml").write_text("version: 1\nrooms: {}\n", encoding="utf-8")
    (inv_dir / "hosts.yaml").write_text("version: 1\nhosts: []\n", encoding="utf-8")

    assert (
        runner.invoke(
            app, ["room", "add", "office", "192.168.0.20", "192.168.0.25", "-c", str(cfg_path)]
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app, ["room", "add", "office", "192.168.0.20", "192.168.0.25", "-c", str(cfg_path)]
        ).exit_code
        == 1
    )
    assert (
        runner.invoke(
            app, ["room", "resize", "office", "192.168.0.20", "192.168.0.30", "-c", str(cfg_path)]
        ).exit_code
        == 0
    )
    nxt = runner.invoke(app, ["room", "next-ip", "office", "-c", str(cfg_path)])
    assert nxt.exit_code == 0 and "192.168.0.20" in nxt.stdout
    assert runner.invoke(app, ["room", "next-ip", "missing", "-c", str(cfg_path)]).exit_code == 1

    # host add (pending), list, assign, promote, list filters, retire --keep-ip
    assert (
        runner.invoke(
            app,
            [
                "host",
                "add",
                "tablet",
                "--mac",
                "aa:bb:cc:dd:ee:44",
                "--mode",
                "dynamic",
                "--status",
                "pending",
                "-c",
                str(cfg_path),
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            ["host", "promote", "tablet", "--room", "office", "-c", str(cfg_path)],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            ["host", "assign", "tablet", "--ip", "192.168.0.25", "-c", str(cfg_path)],
        ).exit_code
        == 0
    )
    h_list = runner.invoke(
        app, ["host", "list", "--room", "office", "--status", "active", "-c", str(cfg_path)]
    )
    assert h_list.exit_code == 0 and "tablet" in h_list.stdout
    assert (
        runner.invoke(app, ["host", "retire", "tablet", "--keep-ip", "-c", str(cfg_path)]).exit_code
        == 0
    )

    # room remove refuses while referenced unless --force
    assert runner.invoke(app, ["room", "remove", "office", "-c", str(cfg_path)]).exit_code == 1
    assert (
        runner.invoke(app, ["room", "remove", "office", "--force", "-c", str(cfg_path)]).exit_code
        == 0
    )
    assert runner.invoke(app, ["room", "remove", "office", "-c", str(cfg_path)]).exit_code == 1

    # discover Rich table + --dry-run
    snap_id = "20261124T200000Z"
    snaps = tmp_path / "snapshots"
    snaps.mkdir(parents=True)
    (snaps / "LATEST").write_text(f"{snap_id}\n", encoding="utf-8")
    diag = snaps / snap_id / "primary" / "diagnostics"
    diag.mkdir(parents=True)
    (diag / "neighbors.json").write_text(
        '[{"dst": "192.168.0.88", "lladdr": "04:cf:8c:cd:63:52", "state": ["REACHABLE"]}]',
        encoding="utf-8",
    )
    disc_table = runner.invoke(
        app,
        ["discover", "--config", str(cfg_path), "--dry-run", "--all"],
        env={"COLUMNS": "160"},
    )
    assert disc_table.exit_code == 0
    assert "Dry-run mode" in disc_table.stdout
    assert "unknown-cd6352" in disc_table.stdout
    assert "04:cf:8c:cd:63:52" in disc_table.stdout
    assert "💿" not in disc_table.stdout


def test_backup_keys_cli_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from victor.pull import KeyBackupResult

    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(
        "servers:\n  primary:\n    role: primary\n    host: 192.168.0.2\n",
        encoding="utf-8",
    )
    out_dir = tmp_path.parent / f"{tmp_path.name}-keys"
    captured: dict[str, object] = {}

    def _fake_backup(
        config: object,
        *,
        base_dir: Path,
        output_dir: Path | None,
        server_filter: str | None,
    ) -> KeyBackupResult:
        captured["base_dir"] = base_dir
        captured["output_dir"] = output_dir
        captured["server_filter"] = server_filter
        return KeyBackupResult(
            backup_id="20261125T080000Z",
            backup_dir=out_dir / "20261125T080000Z",
            files_saved=4,
            warnings=[],
        )

    monkeypatch.setattr("victor.cli.backup_dnssec_keys", _fake_backup)
    res = runner.invoke(
        app,
        ["backup-keys", "--config", str(cfg_path), "-o", str(out_dir)],
    )
    assert res.exit_code == 0
    assert "Backed up 4 key/secret file(s)" in res.stdout
    assert captured["output_dir"] == out_dir


def test_deploy_json_requires_yes_or_dry_run(tmp_path: Path) -> None:
    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(
        "servers:\n  primary:\n    role: primary\n    host: 192.168.0.2\n",
        encoding="utf-8",
    )
    res = runner.invoke(app, ["deploy", "--config", str(cfg_path), "--json"])
    assert res.exit_code == 1
    assert "--json cannot prompt interactively" in res.stdout
