"""Unit tests for Victor configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from victor.config import VictorConfig, load_config, render_example_config


def test_example_config_is_valid_sles15_template(tmp_path: Path) -> None:
    cfg_path = tmp_path / "victor.yaml"
    cfg_path.write_text(render_example_config(), encoding="utf-8")

    cfg = load_config(cfg_path)
    assert cfg.network.subnet_cidr == "192.168.0.0/23"
    assert cfg.servers["primary"].paths.named_conf == "/etc/named.conf"
    assert cfg.servers["primary"].paths.dhcpd_conf == "/etc/dhcpd.conf"
    assert cfg.servers["primary"].paths.dhcpd_include is None
    assert cfg.servers["primary"].paths.dhcpd_leases == "/var/lib/dhcp/db/dhcpd.leases"
    assert cfg.servers["primary"].command_timeout == 60.0
    assert cfg.servers["secondary"].role == "secondary"

    custom_cfg = VictorConfig.model_validate(
        {
            "servers": {
                "primary": {
                    "role": "primary",
                    "host": "192.168.0.2",
                    "paths": {"dhcpd_include": "/etc/dhcpd.static"},
                }
            }
        }
    )
    assert custom_cfg.servers["primary"].paths.dhcpd_include == "/etc/dhcpd.static"


@pytest.mark.parametrize("bad_name", [".", "..", "a/b", "host.name"])
def test_rejects_unsafe_server_names(bad_name: str) -> None:
    with pytest.raises(ValueError, match="Invalid server name"):
        VictorConfig.model_validate(
            {"servers": {bad_name: {"role": "primary", "host": "192.168.0.2"}}}
        )


def test_network_cidr_is_normalized() -> None:
    cfg = VictorConfig.model_validate(
        {
            "network": {"subnet_cidr": "192.168.0.42/23"},
            "servers": {"primary": {"role": "primary", "host": "192.168.0.2"}},
        }
    )
    assert cfg.network.subnet_cidr == "192.168.0.0/23"


def test_rejects_multiple_primary_servers() -> None:
    with pytest.raises(ValueError, match="at most one primary"):
        VictorConfig.model_validate(
            {
                "servers": {
                    "p1": {"role": "primary", "host": "a"},
                    "p2": {"role": "primary", "host": "b"},
                }
            }
        )


def test_load_config_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")


def test_load_config_non_mapping_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "victor.yaml"
    bad_file.write_text(yaml.safe_dump(["not", "a", "dict"]), encoding="utf-8")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_config(bad_file)
