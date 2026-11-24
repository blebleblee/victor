# Victor (`victor`)

> *"I'm Victor. I fix messy DNS & DHCP."*

A DevOps-first CLI tool for managing a dual-server homelab running **BIND9 (`named`)** + **ISC DHCP (`dhcpd`)** with **AdGuard Home** upstream forwarding across a shared `/23` LAN (main zone + `lab` subzone).

## Features (Planned Vertical Slices)

- **SSH Pull & Git Snapshots:** Pull live `named` and `dhcpd` configs, leases, and ARP tables cleanly (`rndc freeze/thaw` safe).
- **Service & Config Auditing:** Verify BIND9 syntax, primary/secondary zone transfers, AdGuard upstream reachability, and DHCP failover parity.
- **YAML Source of Truth (Gitea-ready):** Schema-validated inventory of zones, soft room IP blocks, and hosts.
- **Safe LAN Discovery:** Reconcile `dhcpd.leases`, ARP/`ip neigh`, and optional scans without ever deleting offline devices.
- **Template Generation & Container Validation:** Generate clean primary/secondary configs and test with real `bind9`/`dhcpd` tools.
- **Atomic SSH Deploy & Auto-Rollback:** `--dry-run` diffs, remote backup, pre-flight checks, reload, smoke test, and rollback on failure.

## Quickstart (Development)

```bash
uv sync
uv run victor --help
uv run victor doctor
```

## Quality Gates

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest tests/unit -v
```

## Documentation

- [Product & Technical Specification](docs/SPEC.md)
- [DevOps Playbook](docs/DEVOPS_PLAYBOOK.md)
- [Architecture Decision Records](docs/adr/)
