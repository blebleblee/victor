"""Dockerized integration tests validating generated BIND9 and ISC DHCP configs."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
from pathlib import Path

import pytest

from victor.build import build_configs
from victor.config import VictorConfig
from victor.inventory import (
    DhcpServiceSettings,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    save_inventory,
)


def _docker_available() -> bool:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return False
    probe = subprocess.run(
        [docker_bin, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0


@pytest.mark.integration
def test_docker_named_checkconf_checkzone_and_dhcpd_t(tmp_path: Path) -> None:
    """Validate real generated BIND9 and dhcpd configs inside official containers."""
    if not _docker_available():
        pytest.skip("Docker daemon is not running; skipping container validation.")

    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
            },
            "servers": {
                "primary": {"role": "primary", "host": "192.168.0.2"},
                "secondary": {"role": "secondary", "host": "192.168.0.3"},
            },
        }
    )
    inv = Inventory(
        network=NetworkInventory(
            subnet_cidr="192.168.0.0/23",
            gateway=ipaddress.IPv4Address("192.168.0.1"),
            dhcp=DhcpServiceSettings(
                dynamic_pools=[
                    DynamicPoolDef(
                        start=ipaddress.IPv4Address("192.168.1.100"),
                        end=ipaddress.IPv4Address("192.168.1.200"),
                    )
                ]
            ),
        ),
        hosts=[
            HostEntry(
                hostname="nas",
                zone="main",
                ip=ipaddress.IPv4Address("192.168.0.10"),
                mac="aa:bb:cc:dd:ee:10",
                mode="reserved",
                status="active",
            )
        ],
    )
    save_inventory(inv, tmp_path / "inventory")

    manifest = build_configs(cfg, base_dir=tmp_path, validate=True, require_validation=True)
    docker_passes = [
        v for v in manifest.validations if v.backend == "docker" and v.status == "pass"
    ]
    assert docker_passes
