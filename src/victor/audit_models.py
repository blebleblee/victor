"""Shared audit data models, snapshot resolution, and zone helpers."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from victor.config import (
    ServerConfig,
    VictorConfig,
    is_secret_or_artifact_path,
    reverse_subnets_for_cidr,
)
from victor.transport import RemoteTransport

TransportFactory = Callable[[ServerConfig], RemoteTransport]
Severity = Literal["pass", "info", "warn", "fail"]
Category = Literal["bind", "dhcp", "adguard", "runtime", "snapshot", "inventory"]


class AuditFinding(BaseModel):
    """Single check outcome produced by `victor audit`."""

    check_id: str
    category: Category
    severity: Severity
    server: str
    title: str
    detail: str
    remediation: str | None = None


class AuditReport(BaseModel):
    """Structured report aggregating all findings for an audit run."""

    snapshot_id: str
    live_checks_run: bool = False
    findings: list[AuditFinding] = Field(default_factory=list)

    @property
    def counts(self) -> dict[Severity, int]:
        """Return counts grouped by severity."""
        totals: dict[Severity, int] = {"pass": 0, "info": 0, "warn": 0, "fail": 0}
        for finding in self.findings:
            totals[finding.severity] += 1
        return totals

    def has_failures(self, *, strict: bool = False) -> bool:
        """Return True if any failing (or warning under --strict) findings exist."""
        counts = self.counts
        if counts["fail"] > 0:
            return True
        return strict and counts["warn"] > 0


def resolve_snapshot_id(base_dir: Path, config: VictorConfig, snapshot_id: str | None) -> str:
    """Resolve an explicit snapshot ID or read `snapshots/LATEST`."""
    snapshots_base = base_dir / config.workspace.snapshots_dir
    if snapshot_id is not None:
        target = snapshots_base / snapshot_id
        if not target.is_dir():
            raise FileNotFoundError(f"Snapshot '{snapshot_id}' not found under {snapshots_base}")
        return snapshot_id

    latest_file = snapshots_base / "LATEST"
    if not latest_file.is_file():
        raise FileNotFoundError(f"No snapshots found at {snapshots_base}. Run 'victor pull' first.")
    resolved = latest_file.read_text(encoding="utf-8").strip()
    if not resolved or not (snapshots_base / resolved).is_dir():
        raise FileNotFoundError(
            f"LATEST points to missing snapshot '{resolved}' under {snapshots_base}."
        )
    return resolved


def is_expected_skipped_include(path: str) -> bool:
    """Return True if an included path is intentionally omitted from snapshots."""
    return is_secret_or_artifact_path(path)


def expected_zones(config: VictorConfig) -> list[str]:
    """Return all configured forward and DDNS zone names."""
    zones: list[str] = []
    for z in (*config.network.all_forward_zones(), *config.network.ddns_zones):
        clean = z.strip().rstrip(".")
        if clean and clean not in zones:
            zones.append(clean)
    return zones


def expected_reverse_zones(config: VictorConfig) -> list[str]:
    """Return expected `/24` `.in-addr.arpa` reverse zones across all managed CIDRs."""
    origins: list[str] = []
    for cidr in config.network.all_managed_cidrs():
        try:
            rev_pairs = reverse_subnets_for_cidr(cidr)
        except ValueError:
            continue
        for origin, _ in rev_pairs:
            if origin not in origins:
                origins.append(origin)
    return origins
