"""Unit tests for SSH/SFTP transport sudo wrapping, host key policy, and permission fallbacks."""

from __future__ import annotations

import base64
import errno
from pathlib import Path
from typing import Any

import paramiko
import pytest

from victor.config import ServerConfig
from victor.transport import ParamikoTransport, _format_sudo_command


def test_format_sudo_command_wraps_compound_shells() -> None:
    assert _format_sudo_command("rndc freeze home.arpa") == "sudo -n rndc freeze home.arpa"
    compound = _format_sudo_command("mkdir -p /var/backups/victor && cp -p /etc/named.conf /bak")
    assert compound.startswith("sudo -n sh -c ")
    assert "&&" in compound


def test_paramiko_transport_strict_host_keys_and_sudo_sftp_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded_policies: list[type[paramiko.MissingHostKeyPolicy]] = []
    executed_cmds: list[str] = []

    events: list[str] = []
    timeouts_seen: list[float | None] = []
    sftp_timeouts: list[float | None] = []

    class _FakeChannel:
        def __init__(self, rc: int) -> None:
            self._rc = rc

        def settimeout(self, timeout: float | None) -> None:
            sftp_timeouts.append(timeout)

        def recv_exit_status(self) -> int:
            events.append("recv_exit_status")
            return self._rc

        def close(self) -> None:
            events.append("channel.close")

    class _FakeStream:
        def __init__(self, payload: bytes, rc: int = 0) -> None:
            self._payload = payload
            self.channel = _FakeChannel(rc)

        def read(self) -> bytes:
            events.append("stream.read")
            return self._payload

    class _FakeSftp:
        def get_channel(self) -> _FakeChannel:
            return _FakeChannel(0)

        def stat(self, path: str) -> Any:
            raise PermissionError("EACCES")

        def open(self, path: str, mode: str) -> Any:
            raise PermissionError("EACCES")

        def listdir_attr(self, path: str) -> list[Any]:
            raise PermissionError("EACCES")

        def close(self) -> None:
            pass

    class _FakeSSHClient:
        def load_system_host_keys(self) -> None:
            pass

        def load_host_keys(self, filename: str) -> None:
            pass

        def set_missing_host_key_policy(self, policy: paramiko.MissingHostKeyPolicy) -> None:
            recorded_policies.append(type(policy))

        def connect(self, **kwargs: Any) -> None:
            pass

        def open_sftp(self) -> _FakeSftp:
            return _FakeSftp()

        def exec_command(
            self, cmd: str, timeout: float | None = None
        ) -> tuple[None, _FakeStream, _FakeStream]:
            executed_cmds.append(cmd)
            timeouts_seen.append(timeout)
            if cmd.startswith("sudo -n test -e "):
                return None, _FakeStream(b"", 0), _FakeStream(b"")
            if cmd.startswith("sudo -n test -d "):
                return None, _FakeStream(b"", 0), _FakeStream(b"")
            if cmd.startswith("sudo -n base64 "):
                encoded = base64.b64encode(b"secret-named-conf")
                return None, _FakeStream(encoded, 0), _FakeStream(b"")
            if cmd.startswith("sudo -n find "):
                return None, _FakeStream(b"/etc/named.d/zones.conf\n", 0), _FakeStream(b"")
            return None, _FakeStream(b"", 0), _FakeStream(b"")

        def close(self) -> None:
            pass

    monkeypatch.setattr(paramiko, "SSHClient", _FakeSSHClient)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    srv = ServerConfig(role="primary", host="192.168.0.2", use_sudo=True, command_timeout=42.0)
    tr = ParamikoTransport(srv)

    assert recorded_policies == [paramiko.RejectPolicy]
    assert tr.file_exists("/etc/named.conf") is True
    assert tr.read_bytes("/etc/named.conf") == b"secret-named-conf"
    assert tr.list_files_recursive("/etc/named.d") == ["/etc/named.d/zones.conf"]
    # Verify streams are drained BEFORE recv_exit_status() (prevents SSH window hang, N5)
    assert events[:3] == ["stream.read", "stream.read", "recv_exit_status"]
    assert all(t == 42.0 for t in timeouts_seen)
    assert sftp_timeouts == [42.0]
    tr.close()


def test_file_exists_and_is_dir_only_treat_enoent_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FakeChannel:
        def settimeout(self, timeout: float | None) -> None:
            pass

    class _FakeSftp:
        def __init__(self) -> None:
            self.exc: OSError = FileNotFoundError(errno.ENOENT, "missing")

        def get_channel(self) -> _FakeChannel:
            return _FakeChannel()

        def stat(self, path: str) -> Any:
            raise self.exc

        def close(self) -> None:
            pass

    fake_sftp = _FakeSftp()

    class _FakeSSHClient:
        def load_system_host_keys(self) -> None:
            pass

        def load_host_keys(self, filename: str) -> None:
            pass

        def set_missing_host_key_policy(self, policy: paramiko.MissingHostKeyPolicy) -> None:
            pass

        def connect(self, **kwargs: Any) -> None:
            pass

        def open_sftp(self) -> _FakeSftp:
            return fake_sftp

        def close(self) -> None:
            pass

    monkeypatch.setattr(paramiko, "SSHClient", _FakeSSHClient)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    tr = ParamikoTransport(ServerConfig(role="primary", host="192.168.0.2", use_sudo=True))

    # ENOENT returns False without propagating
    fake_sftp.exc = FileNotFoundError(errno.ENOENT, "missing")
    assert tr.file_exists("/etc/missing") is False
    assert tr.is_dir("/etc/missing-dir") is False

    # TimeoutError and non-ENOENT OSErrors must propagate (U1)
    for err in (TimeoutError("sftp stat timed out"), OSError(errno.EIO, "i/o failure")):
        fake_sftp.exc = err
        with pytest.raises(OSError):
            tr.file_exists("/etc/named.conf")
        with pytest.raises(OSError):
            tr.is_dir("/etc/named.d")

    tr.close()
