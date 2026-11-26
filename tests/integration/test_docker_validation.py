"""Dockerized integration tests validating generated BIND9 and ISC DHCP configs."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
from pathlib import Path

import pytest

from victor.build import build_configs
from victor.config import HypervisorZoneConfig, VictorConfig
from victor.inventory import (
    DhcpServiceSettings,
    DnssecPolicyConfig,
    DynamicPoolDef,
    HostEntry,
    Inventory,
    NetworkInventory,
    ZoneSettings,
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


@pytest.mark.integration
def test_docker_validates_dnssec_policy_and_extra_hypervisor_zones(tmp_path: Path) -> None:
    """Validate dnssec-policy, inline-signing, extra_zones, and routed PTRs in containers."""
    if not _docker_available():
        pytest.skip("Docker daemon is not running; skipping container validation.")

    cfg = VictorConfig.model_validate(
        {
            "network": {
                "subnet_cidr": "192.168.0.0/23",
                "main_domain": "home.arpa",
                "lab_domain": "lab.home.arpa",
                "ddns_zones": ["home.arpa", "lab.home.arpa"],
                "extra_zones": [
                    {
                        "domain": "vmhost.lab.home.arpa",
                        "subnets": ["192.168.50.0/24"],
                        "ddns_enabled": False,
                        "delegated_from": "lab.home.arpa",
                    }
                ],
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
            dnssec_policies={
                "home-no-rotate": DnssecPolicyConfig(
                    statements=[
                        "keys {",
                        "    ksk key-directory lifetime unlimited algorithm ecdsap256sha256;",
                        "    zsk key-directory lifetime unlimited algorithm ecdsap256sha256;",
                        "};",
                    ]
                )
            },
            acls={
                "trusted": DnssecPolicyConfig(statements=["192.168.0.0/23;", "localhost;"]),
            },
            logging=DnssecPolicyConfig(
                statements=[
                    'channel default_debug { file "data/named.run"; severity dynamic; };',
                    "category default { default_debug; };",
                ]
            ),
            controls=DnssecPolicyConfig(
                statements=["inet 127.0.0.1 port 953 allow { localhost; };"]
            ),
            statistics_channels=DnssecPolicyConfig(
                statements=["inet 127.0.0.1 port 8053 allow { trusted; };"]
            ),
            extra_zones=[
                HypervisorZoneConfig(
                    domain="vmhost.lab.home.arpa",
                    subnets=["192.168.50.0/24"],
                    ddns_enabled=False,
                    delegated_from="lab.home.arpa",
                )
            ],
            zones={
                "main": ZoneSettings(
                    name="home.arpa",
                    serial=2026112501,
                    dnssec_policy="home-no-rotate",
                    key_directory="/var/lib/named",
                    inline_signing=True,
                ),
            },
        ),
        hosts=[
            HostEntry(
                hostname="vm1",
                zone="vmhost.lab.home.arpa",
                ip=ipaddress.IPv4Address("192.168.50.10"),
                mode="static",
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
