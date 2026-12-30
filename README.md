# Victor (`victor`)

> *"I'm Victor. I fix messy DNS & DHCP."*

A DevOps-first CLI tool for managing a dual-server homelab running **BIND9 (`named`)** + **ISC DHCP (`dhcpd`)** with **AdGuard Home** upstream forwarding across a shared `/23` LAN plus routed hypervisor subnets (main zone, `lab` subzone, `extra_zones`, reverse `/24` PTR zones, and BIND9 `dnssec-policy` / `inline-signing`).

## Capabilities

- **`victor doctor`**: Check local dependencies (`git`, `ssh`, `podman`, `docker`, `nmap`) and test SSH connectivity (`--config`, strict `known_hosts` by default unless `strict_host_key_checking: false`).
- **`victor init`**: Initialize a GitOps workspace (`victor.yaml`, `.gitignore`, `victor.example.yaml`, `snapshots/`, `inventory/`, `generated/`).
- **`victor pull`**: Pull live `named` and `dhcpd` configs (following `named.conf`, `dhcpd.conf`, and zone `$INCLUDE` files), leases, and `ip neigh` tables cleanly (`rndc freeze/thaw` safe, key/DNSSEC `.key`/`.private`/`.state`/`.jbk`/`.signed` files skipped including legacy `K*.key` includes, inline secrets scrubbed on config files).
- **`victor backup-keys`**: Back up DNSSEC keys (`K*.private`, `K*.key`, `K*.state`, `dsset-*`), TSIG keys, and `/etc/rndc.key` safely outside Git (`chmod 0700`/`0600`).
- **`victor audit`**: Validate BIND9/AdGuard wiring, `dnssec-policy`/`inline-signing`, split-view collisions (`bind.views.duplicate_zones`), occluded parent-zone records and out-of-zone records, zone files/includes (`legacy_dnskey`), `extra_zones`, DHCP failover parity, reservation parity, inventory drift, and optional `--live` server checks (`dig DNSKEY`, private keys, SOA sync).
- **`victor import`**: Bootstrap or `--merge` pulled configs into schema-validated `inventory/*.yaml` (`network.yaml`, `rooms.yaml`, `hosts.yaml`); refuses on missing zone `$INCLUDE` files unless `--allow-missing-includes` is passed. With `carry_live_named_conf` / `carry_live_dhcpd_conf` it also keeps each server's `named.conf` and `dhcpd.conf` verbatim under `inventory/carried/`, so build reproduces the live setup exactly. With `import_live_design` it reads the same design (BIND options, zone statements, DHCP options, PXE rules, lab subnets) into `network.yaml` instead, so build renders both servers' files from templates and a new lab is one `extra_zones` entry ([User Guide](docs/USER_GUIDE.md#rendering-the-live-design-from-templates-import_live_design)).
- **`victor room` / `victor host`**: Soft per-room `/23` IP block allocator, overlap detection, overflow warnings, routed VM host placement in `extra_zones`, and safe host lifecycle (`pending` -> `active` -> `offline` -> `retired`).
- **`victor discover`**: Reconcile `dhcpd.leases`, `ip neigh`, and optional `nmap -sn` scans without ever auto-deleting offline hosts.
- **`victor build`**: Render deterministic primary & secondary BIND9 (including `acl`, `logging`, `controls`, `statistics-channels`, `allow-query`/`allow-recursion`, `dnssec-policy`, auto parent `NS` delegations, multi-zone `/24` PTRs) and ISC DHCP configs with DDNS `DHCID` preservation (including DHCP-registered `dns: ddns` reservations) and validation using local tools, Podman, or Docker.
- **`victor deploy`**: Unified diff preview (`--dry-run`), timestamped backups (including primary on-host `/keys/` backup), staged remote validation, `rndc freeze/thaw`, service reload (`--force-reload`, `--allow-unvalidated`), `dig` smoke checks across all managed zones, and automatic rollback on failure.

## Quickstart

```bash
# Run from source with uv
uv sync
uv run victor --version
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
