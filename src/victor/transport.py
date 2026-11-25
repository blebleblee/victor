"""SSH/SFTP transport abstraction for interacting with remote servers."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import errno
import os
import posixpath
import shlex
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import paramiko

from victor.config import ServerConfig

_SHELL_META = ("&&", "||", ";", "|", ">", "<", "*", "$")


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


def _is_permission_error(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM)


def _is_not_found_error(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or exc.errno == errno.ENOENT


def _format_sudo_command(command: str) -> str:
    """Wrap compound shell commands in `sudo -n sh -c` so every part runs privileged."""
    if any(op in command for op in _SHELL_META):
        return f"sudo -n sh -c {shlex.quote(command)}"
    return f"sudo -n {command}"


def _resolve_ssh_options(
    server: ServerConfig,
) -> tuple[str, int, str | None, str | None, str | None]:
    """Resolve host, port, user, key path, and ProxyCommand using ~/.ssh/config."""
    hostname = server.host
    port = server.port
    username = server.user
    key_filename = str(server.key_path.expanduser()) if server.key_path else None
    proxy_command: str | None = None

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
        if lookup.get("proxycommand"):
            proxy_command = str(lookup["proxycommand"])

    return hostname, port, username, key_filename, proxy_command


class ParamikoTransport:
    """SSH/SFTP client backed by Paramiko with strict known_hosts checking by default."""

    def __init__(
        self,
        server: ServerConfig,
        *,
        timeout: float = 15.0,
        command_timeout: float | None = None,
    ) -> None:
        self._server = server
        self._command_timeout = (
            command_timeout if command_timeout is not None else server.command_timeout
        )
        self._client = paramiko.SSHClient()
        self._client.load_system_host_keys()
        user_known_hosts = Path.home() / ".ssh" / "known_hosts"
        if user_known_hosts.is_file():
            self._client.load_host_keys(str(user_known_hosts))

        if server.strict_host_key_checking:
            self._client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        hostname, port, username, key_filename, proxy_cmd = _resolve_ssh_options(server)
        sock = paramiko.ProxyCommand(proxy_cmd) if proxy_cmd else None
        self._client.connect(
            hostname=hostname,
            port=port,
            username=username,
            key_filename=key_filename,
            sock=sock,
            timeout=timeout,
            allow_agent=True,
            look_for_keys=True,
        )
        self._sftp: paramiko.SFTPClient | None = self._open_sftp()

    def _open_sftp(self) -> paramiko.SFTPClient:
        sftp = self._client.open_sftp()
        sftp_chan = sftp.get_channel()
        if sftp_chan is not None:
            sftp_chan.settimeout(self._command_timeout)
        return sftp

    def _invalidate_sftp(self) -> None:
        if self._sftp is not None:
            with contextlib.suppress(OSError, paramiko.SSHException):
                self._sftp.close()
            self._sftp = None

    def _ensure_sftp(self) -> paramiko.SFTPClient:
        if self._sftp is not None:
            chan = self._sftp.get_channel()
            if chan is None or not bool(getattr(chan, "closed", False)):
                return self._sftp
            self._invalidate_sftp()
        self._sftp = self._open_sftp()
        return self._sftp

    def _wait_exit_status(
        self,
        pool: concurrent.futures.ThreadPoolExecutor,
        channel: Any,
        command: str,
    ) -> int:
        ready_fn = getattr(channel, "exit_status_ready", None)
        if callable(ready_fn):
            deadline = time.monotonic() + self._command_timeout
            while not ready_fn():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out waiting for exit status after {self._command_timeout:.1f}s: "
                        f"{command}"
                    )
                time.sleep(min(0.05, remaining))
            return int(channel.recv_exit_status())
        try:
            exit_fut = pool.submit(channel.recv_exit_status)
            return int(exit_fut.result(timeout=self._command_timeout))
        except concurrent.futures.TimeoutError as exc:
            raise TimeoutError(
                f"Timed out waiting for exit status after {self._command_timeout:.1f}s: {command}"
            ) from exc

    def run(self, command: str, *, sudo: bool = False) -> CommandResult:
        """Execute a command over SSH, draining streams with an inactivity timeout."""
        full_cmd = _format_sudo_command(command) if (sudo and self._server.use_sudo) else command
        _, stdout_stream, stderr_stream = self._client.exec_command(
            full_cmd, timeout=self._command_timeout
        )
        # Drain stdout & stderr concurrently before recv_exit_status() to prevent SSH window hang.
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        try:
            out_fut = pool.submit(stdout_stream.read)
            err_fut = pool.submit(stderr_stream.read)
            stdout_bytes = out_fut.result()
            stderr_bytes = err_fut.result()
            returncode = self._wait_exit_status(pool, stdout_stream.channel, full_cmd)
        except BaseException:
            close_fn = getattr(stdout_stream.channel, "close", None)
            if callable(close_fn):
                close_fn()
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown(wait=True)
        stdout = stdout_bytes.decode("utf-8", errors="replace")
        stderr = stderr_bytes.decode("utf-8", errors="replace")
        return CommandResult(command=full_cmd, returncode=returncode, stdout=stdout, stderr=stderr)

    def _sudo_path_check(self, flag: str, remote_path: str) -> bool:
        """Run `test -e`/`test -d` under sudo with explicit Y/N markers to distinguish refusal."""
        quoted = shlex.quote(remote_path)
        res = self.run(f"test {flag} {quoted} && echo Y || echo N", sudo=True)
        marker = res.stdout.strip()
        if res.returncode == 0 and marker == "Y":
            return True
        if res.returncode == 0 and marker == "N":
            return False
        detail = (res.stderr or res.stdout).strip() or f"exit {res.returncode}"
        raise OSError(f"sudo test {flag} failed for {remote_path}: {detail}")

    def file_exists(self, remote_path: str) -> bool:
        """Return True if the remote path exists (falling back to sudo test when needed)."""
        try:
            self._ensure_sftp().stat(remote_path)
            return True
        except OSError as exc:
            if _is_not_found_error(exc):
                return False
            if _is_permission_error(exc) and self._server.use_sudo:
                return self._sudo_path_check("-e", remote_path)
            self._invalidate_sftp()
            raise
        except paramiko.SSHException:
            self._invalidate_sftp()
            raise

    def is_dir(self, remote_path: str) -> bool:
        """Return True if remote_path is a directory."""
        try:
            attrs = self._ensure_sftp().stat(remote_path)
            return attrs.st_mode is not None and stat.S_ISDIR(attrs.st_mode)
        except OSError as exc:
            if _is_not_found_error(exc):
                return False
            if _is_permission_error(exc) and self._server.use_sudo:
                return self._sudo_path_check("-d", remote_path)
            self._invalidate_sftp()
            raise
        except paramiko.SSHException:
            self._invalidate_sftp()
            raise

    def read_bytes(self, remote_path: str) -> bytes:
        """Download and return raw bytes, falling back to sudo base64 on root-only files."""
        try:
            with self._ensure_sftp().open(remote_path, "rb") as remote_file:
                return bytes(remote_file.read())
        except OSError as exc:
            if _is_permission_error(exc) and self._server.use_sudo:
                res = self.run(f"base64 {shlex.quote(remote_path)}", sudo=True)
                if res.returncode != 0:
                    raise OSError(res.stderr.strip() or f"Failed to read {remote_path}") from exc
                return base64.b64decode("".join(res.stdout.split()))
            if not _is_not_found_error(exc):
                self._invalidate_sftp()
            raise
        except paramiko.SSHException:
            self._invalidate_sftp()
            raise

    def _mkdir_p(self, remote_dir: str) -> None:
        parts = [p for p in remote_dir.split("/") if p]
        current = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            current = posixpath.join(current, part) if current else part
            if not self.is_dir(current):
                self._ensure_sftp().mkdir(current)

    def write_bytes(self, remote_path: str, data: bytes) -> None:
        """Upload raw bytes to a remote file, creating parent directories first."""
        try:
            parent = posixpath.dirname(remote_path)
            if parent:
                self._mkdir_p(parent)
            with self._ensure_sftp().open(remote_path, "wb") as remote_file:
                remote_file.write(data)
        except (OSError, paramiko.SSHException):
            self._invalidate_sftp()
            raise

    def list_files_recursive(self, remote_dir: str) -> list[str]:
        """Recursively list regular files under remote_dir (with sudo fallback)."""
        if not self.is_dir(remote_dir):
            return []

        try:
            collected: list[str] = []
            for entry in self._ensure_sftp().listdir_attr(remote_dir):
                child = posixpath.join(remote_dir, entry.filename)
                mode = entry.st_mode or 0
                if stat.S_ISDIR(mode):
                    collected.extend(self.list_files_recursive(child))
                elif stat.S_ISREG(mode):
                    collected.append(child)
            return sorted(collected)
        except OSError as exc:
            if _is_not_found_error(exc):
                return []
            if _is_permission_error(exc) and self._server.use_sudo:
                res = self.run(f"find {shlex.quote(remote_dir)} -type f", sudo=True)
                if res.returncode != 0:
                    raise OSError(res.stderr.strip() or f"Failed to list {remote_dir}") from exc
                return sorted(line.strip() for line in res.stdout.splitlines() if line.strip())
            self._invalidate_sftp()
            raise
        except paramiko.SSHException:
            self._invalidate_sftp()
            raise

    def close(self) -> None:
        """Close SFTP and SSH sessions."""
        self._invalidate_sftp()
        self._client.close()
