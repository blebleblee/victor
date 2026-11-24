"""Shared pytest isolation fixtures for unit tests."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _stub_host_validator_bins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub `shutil.which` globally across unit tests for host/CI runner isolation.

    Intentional broad scope: unit tests must never accidentally invoke host or runner
    `named-checkconf`, `dhcpd`, or `docker` binaries. Tests exercising validator wiring
    explicitly override `victor.build.shutil.which` locally with `monkeypatch`.
    """
    monkeypatch.setattr("shutil.which", lambda _: None)
