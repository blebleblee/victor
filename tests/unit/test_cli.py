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
    assert "doctor" in result.stdout
    assert "init" in result.stdout
    assert "pull" in result.stdout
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


def test_init_creates_workspace_and_respects_existing_config(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "victor.yaml").exists()
    assert (tmp_path / "victor.example.yaml").exists()
    assert (tmp_path / "snapshots" / ".gitkeep").exists()

    (tmp_path / "victor.yaml").write_text("custom: true\n", encoding="utf-8")
    second = runner.invoke(app, ["init", str(tmp_path)])
    assert second.exit_code == 0
    assert (tmp_path / "victor.yaml").read_text(encoding="utf-8") == "custom: true\n"


def test_pull_fails_gracefully_with_missing_config(tmp_path: Path) -> None:
    result = runner.invoke(app, ["pull", "--config", str(tmp_path / "missing.yaml")])
    assert result.exit_code == 1
    assert "Config error" in result.stdout
