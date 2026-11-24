# Victor (`victor`)

> *"I'm Victor. I fix messy DNS & DHCP."*

A DevOps-first CLI tool for managing a dual-server homelab running **BIND9 (`named`)** + **ISC DHCP (`dhcpd`)** with **AdGuard Home** upstream forwarding across a shared `/23` LAN (main zone + `lab` subzone + reverse `/24` PTR zones).

## Capabilities

- **`victor doctor`**: Check local dependencies (`git`, `ssh`, `docker`, `nmap`) and test SSH connectivity (`--config`, strict `known_hosts` by default unless `strict_host_key_checking: false`).
- **`victor init`**: Initialize a GitOps workspace (`victor.yaml`, `.gitignore`, `victor.example.yaml`, `snapshots/`, `inventory/`, `generated/`).
- **`victor pull`**: Pull live `named` and `dhcpd` configs, leases, and `ip neigh` tables cleanly (`rndc freeze/thaw` safe, key files skipped, inline secrets scrubbed).
- **`victor audit`**: Validate BIND9/AdGuard wiring, zone files, DHCP failover parity, reservation parity, inventory drift, and optional `--live` server checks.
- **`victor import`**: Bootstrap or `--merge` pulled configs into schema-validated `inventory/*.yaml` (`network.yaml`, `rooms.yaml`, `hosts.yaml`).
- **`victor room` / `victor host`**: Soft per-room `/23` IP block allocator, overlap detection, overflow warnings, and safe host lifecycle (`pending` -> `active` -> `offline` -> `retired`).
- **`victor discover`**: Reconcile `dhcpd.leases`, `ip neigh`, and optional `nmap -sn` scans without ever auto-deleting offline hosts.
- **`victor build`**: Render deterministic primary & secondary BIND9 and ISC DHCP configs with DDNS `DHCID` preservation and local/Docker validation.
- **`victor deploy`**: Unified diff preview (`--dry-run`), timestamped backups, staged remote validation, `rndc freeze/thaw`, service reload (`--force-reload`, `--allow-unvalidated`), `dig` smoke checks, and automatic rollback on failure.

## Quickstart

```bash
# Run from source with uv
uv sync
uv run victor --help
uv run victor doctor

# Or install CLI globally from a release wheel
uv tool install victor-*.whl

# Or install self-contained RPM on SLES 15 (no system Python >=3.12 needed)
zypper addrepo https://<git-host>/api/packages/<owner>/rpm.repo
zypper --gpg-auto-import-keys refresh
zypper install victor

# Or extract the standalone Linux x86_64 tarball anywhere
tar -xzf victor-*-linux-x86_64.tar.gz && ./victor/bin/victor version
```

## Quality Gates

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest tests/unit -v
```

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [Troubleshooting Runbook](docs/RUNBOOK.md)
- [Changelog](CHANGELOG.md)
- [Product & Technical Specification](docs/SPEC.md)
- [DevOps Playbook](docs/DEVOPS_PLAYBOOK.md)
- [Architecture Decision Records](docs/adr/)
