"""Shared pytest isolation fixtures for unit tests."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _stub_host_validator_bins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent unit tests from discovering host bind9/dhcpd/docker binaries."""
    monkeypatch.setattr("shutil.which", lambda _: None)
