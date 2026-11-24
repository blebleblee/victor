"""SSH/SFTP transport abstraction for interacting with remote servers."""

from __future__ import annotations

import os
import posixpath
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import paramiko

from victor.config import ServerConfig


@dataclass(frozen=True)
class CommandResult:
    """Result of executing a remote shell command."""

    command: str
    returncode: int
    stdout: str
    stderr: str


class RemoteTransport(Protocol):
    """Protocol for remote command execution and file transfer."""

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        """Execute a command on the remote host."""

    def file_exists(self, remote_path: str) -> bool:
        """Return True if a remote path exists."""

    def is_dir(self, remote_path: str) -> bool:
        """Return True if a remote path is a directory."""

    def read_bytes(self, remote_path: str) -> bytes:
        """Read bytes from a remote file."""

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        """Write bytes to a remote file, creating parent directories if needed."""

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        """List regular file paths under a remote directory."""

    def close(self) -> None:
        """Close underlying connections."""


def _resolve_ssh_options(server: ServerConfig) -> tuple[str, int, str | None, str | None]:
    """Resolve host, port, user, and key path using ~/.ssh/config when available."""
    hostname = server.host
    port = server.port
    username = server.user
    key_filename = str(server.key_path.expanduser()) if server.key_path else None

    ssh_config_path = Path.home() / ".ssh" / "config"
    if ssh_config_path.exists():
        ssh_config = paramiko.SSHConfig()
        with ssh_config_path.open("r", encoding="utf-8") as handle:
            ssh_config.parse(handle)
        lookup = ssh_config.lookup(server.host)
        hostname = str(lookup.get("hostname", hostname))
        if server.port == 22 and "port" in lookup:
            port = int(lookup["port"])
        if username is None and "user" in lookup:
            username = str(lookup["user"])
        if key_filename is None and "identityfile" in lookup:
            identities = lookup["identityfile"]
            if isinstance(identities, list) and identities:
                key_filename = os.path.expanduser(str(identities[0]))

    return hostname, port, username, key_filename


class ParamikoTransport:
    """SSH/SFTP client backed by Paramiko."""

    def __init__(self, server: ServerConfig, *, timeout: float = 15.0) -> None:
        self._server = server
        self._client = paramiko.SSHClient()
        self._client.load_system_host_keys()
        # Reject unknown host keys by default? Load known_hosts and auto-add only if missing
        # so first-time homelab connections work cleanly while preserving known_hosts checks.
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        hostname, port, username, key_filename = _resolve_ssh_options(server)
        self._client.connect(
            hostname=hostname,
            port=port,
            username=username,
            key_filename=key_filename,
            timeout=timeout,
            allow_agent=True,
            look_for_keys=True,
        )
        self._sftp = self._client.open_sftp()

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        """Execute a command over SSH, optionally wrapping with sudo -n."""
        full_cmd = f"sudo -n {command}" if (sudo and self._server.use_sudo) else command
        _, stdout_stream, stderr_stream = self._client.exec_command(full_cmd)
        returncode = stdout_stream.channel.recv_exit_status()
        stdout = stdout_stream.read().decode("utf-8", errors="replace")
        stderr = stderr_stream.read().decode("utf-8", errors="replace")
        return CommandResult(command=full_cmd, returncode=returncode, stdout=stdout, stderr=stderr)

    def file_exists(self, remote_path: str) -> bool:
        """Return True if the remote path can be stat'd."""
        try:
            self._sftp.stat(remote_path)
            return True
        except OSError:
            return False

    def is_dir(self, remote_path: str) -> bool:
        """Return True if remote_path is a directory."""
        try:
            attrs = self._sftp.stat(remote_path)
            return attrs.st_mode is not None and stat.S_ISDIR(attrs.st_mode)
        except OSError:
            return False

    def read_bytes(self, remote_path: str) -> bytes:
        """Download and return raw bytes of a remote regular file."""
        with self._sftp.open(remote_path, "rb") as remote_file:
            return bytes(remote_file.read())

    def _mkdir_p(self, remote_dir: str) -> None:
        parts = [p for p in remote_dir.split("/") if p]
        current = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            current = posixpath.join(current, part) if current else part
            if not self.is_dir(current):
                self._sftp.mkdir(current)

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        """Upload raw bytes to a remote file, creating parent directories first."""
        parent = posixpath.dirname(remote_path)
        if parent:
            self._mkdir_p(parent)
        with self._sftp.open(remote_path, "wb") as remote_file:
            remote_file.write(data)

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        """Recursively list regular files under remote_dir (ignoring sockets/special files)."""
        if not self.is_dir(remote_dir):
            return []

        collected: list[str] = []
        for entry in self._sftp.listdir_attr(remote_dir):
            child = posixpath.join(remote_dir, entry.filename)
            mode = entry.st_mode or 0
            if stat.S_ISDIR(mode):
                collected.extend(self.list_files_recursive(child))
            elif stat.S_ISREG(mode):
                collected.append(child)
        return sorted(collected)

    def close(self) -> None:
        """Close SFTP and SSH sessions."""
        self._sftp.close()
        self._client.close()
