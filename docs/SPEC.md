# Victor (`victor`) — Product & Technical Specification

> *"I'm Victor. I fix messy DNS & DHCP."*

## 1. Problem Statement

Managing a dual-server homelab network (primary server + secondary NUC) running **BIND9 (`named`)** and **ISC DHCP (`dhcpd`)** with an **AdGuard Home** containerized upstream forwarder currently relies on manual zone edits and manual DHCP sync. Over time this causes:

- Drift between `dhcpd` static reservations on primary and secondary servers.
- Error-prone manual edits to main and `lab` BIND9 zone files (and forgotten SOA serial bumps).
- Cluttered or exhausted per-room IP blocks within the shared `/23` LAN subnet.
- Friction reconciling unknown, firewalled, or temporarily offline devices discovered on the LAN.

**Victor** is a CLI tool that establishes a Git-tracked YAML Source of Truth (synced with your Git remote), audits service health and config correctness, reconciles LAN discoveries safely, renders deterministic primary/secondary configs, validates them locally and remotely, and deploys staged files over SSH with automatic rollback.

---

## 2. Scope & Non-Goals

### In Scope (MVP & Core Slices)
- **SSH Pull & Snapshot:** Pull live BIND9 (`named.conf*`, zone files) and ISC DHCP (`dhcpd.conf`, `dhcpd.leases`) configs + neighbor/ARP tables from primary and secondary servers, storing versioned snapshots locally in Git.
- **Service & Config Auditor:** Validate service wiring and best practices before applying customizations:
  - BIND9 syntax (`named-checkconf`, `named-checkzone`)
  - Primary/secondary zone transfer (`AXFR` IP ACLs; optional TSIG key for DDNS) & AdGuard upstream forwarder reachability
  - ISC DHCP syntax (`dhcpd -t`), failover peer parity, and matching static reservation consistency between primary and secondary
- **YAML Source of Truth & Bootstrap Import:** Parse pulled configs into a clean, schema-validated YAML inventory (zones, rooms/IP blocks, hosts, reservations, dynamic pools, service settings).
- **Room & `/23` IP Allocator:** Soft per-room IP blocks within the shared `/23` subnet, overlap detection, overflow warnings, and smart next-free-IP assignment.
- **Multi-Source LAN Discovery & Reconciliation:** Combine `dhcpd.leases`, server ARP/`ip neigh`, and optional active scan (`nmap`/ARP) into safe lifecycle states (`pending`, `active`, `offline`, `retired`) — **never auto-deleting offline hosts**.
- **Deterministic Template Generation:** Render clean primary and secondary `named` configs, main + `lab` + reverse (`PTR`) zone files, and primary/secondary `dhcpd.conf`. Optionally carry the live `named.conf` and `dhcpd.conf` verbatim and render only zones and reservations, so adoption starts from a zero diff.
- **Staged Deploy & Rollback:** `--dry-run` diff preview, server-side backup, SFTP upload, remote validation, safe `rndc freeze` / zone swap / `rndc thaw` for DDNS zones, service reload/restart, DNS smoke test (`dig`), and automatic rollback on failure.

### Explicit Non-Goals (For Now)
- Managing AdGuard Home blocklists/rewrites directly (Victor only verifies AdGuard is reachable as BIND's upstream forwarder).
- Replacing ISC DHCP with Kea in v1 (though templates/parsers will be modular so Kea support can be added later).
- Web UI / browser dashboard (CLI-first; rich terminal tables & interactive prompts).
- Provisioning OS packages or firewall rules on servers.

---

## 3. Target Infrastructure Model (SLES 15)

| Component | Primary Server (SLES 15) | Secondary Server — NUC (SLES 15) |
| :--- | :--- | :--- |
| **DNS (`named.service`)** | Master (`/etc/named.conf`, `/etc/named.d/`, `/var/lib/named/`) for main zone, `lab` subzone, `extra_zones`, and `/24` reverse PTR zones; accepts DHCP DDNS updates; forwards internet queries to local AdGuard container | Slave/secondary via `AXFR`/NOTIFY; forwards internet queries to local AdGuard container |
| **Upstream DNS** | Containerized AdGuard Home (local port) | Containerized AdGuard Home (local port) |
| **DHCP (`dhcpd.service`)** | Failover primary (`/etc/dhcpd.conf`, `/etc/sysconfig/dhcpd`, `/var/lib/dhcp/db/dhcpd.leases`); `/23` dynamic pool + static host reservations | Failover secondary; `/23` dynamic pool + mirrored static host reservations |
| **Tracking** | Local Git repo pushed to remote | Synchronized via Victor SSH deploy |

---

## 4. Planned CLI Surface

| Command | Purpose |
| :--- | :--- |
| `victor doctor` | Check local dependencies (`git`, `ssh`, `podman`, `docker`, `nmap`) and optional SSH connectivity (`--config`) |
| `victor init` | Initialize a Victor workspace (`victor.yaml`, `.gitignore`, `inventory/`, `snapshots/`, `generated/`) |
| `victor pull` | Pull configs, leases, and ARP state from primary & secondary over SSH (with `rndc freeze/thaw`, `named.conf`/`dhcpd.conf`/zone `$INCLUDE` support, key/DNSSEC exclusions, and secret redaction) |
| `victor backup-keys` | Back up DNSSEC `K*.private`/`.key`/`.state`, `dsset-*`, TSIG, and `rndc.key` files outside Git (`0700`/`0600`) |
| `victor audit` | Audit pulled/generated service configs (BIND, `dnssec-policy`/`inline-signing`, AdGuard forwarder, DHCP failover, `extra_zones`) and inventory constraints |
| `victor import` | Bootstrap/update `inventory/*.yaml` from the latest pulled configs |
| `victor discover` | Reconcile `dhcpd.leases` + ARP + optional active scan against inventory (`pending` / `active` / `offline`) |
| `victor host ...` | List, add, assign room/IP, promote from `pending`, or retire hosts |
| `victor room ...` | List rooms, inspect `/23` utilization, add, resize, remove, or preview next free IP |
| `victor build` | Render primary & secondary BIND9 and ISC DHCP configs and run validators using local tools, Podman, or Docker |
| `victor deploy` | Preview diff (`--dry-run`), backup, upload, validate remotely, reload services, smoke-test, or auto-rollback |

---

## 5. Vertical Slice Delivery Plan

1. **Slice 0 (Done):** Repo setup, Spec, ADRs, CLI skeleton, `ruff` + `mypy` + `pytest` + CI pipeline.
2. **Slice 1 (Done):** `victor.yaml` config schema + SSH transport abstraction + `victor pull` + Git snapshot storage.
3. **Slice 2 (Done):** BIND9 & ISC DHCP parsers + `victor audit` (service wiring + syntax + failover parity checks).
4. **Slice 3 (Done):** YAML inventory schema + `victor import` + `victor room` & `victor host` (`/23` soft room allocator).
5. **Slice 4 (Done):** `victor discover` multi-source reconciliation (`leases` + `ip neigh` + optional scan).
6. **Slice 5 (Done):** Jinja2 config generators (`victor build`) + Dockerized `bind9` / `isc-dhcp-server` integration tests.
7. **Slice 6 (Done):** `victor deploy` staged SSH upload, `rndc freeze/thaw`, smoke tests, and automatic rollback.
8. **Slice 7 (Done):** Hardening, SLES 15 RPM/release packaging, user guide, and troubleshooting runbook.
9. **Slices A–C (Done):** `dhcpd.conf` `include` & FQDN zone import, BIND9 `dnssec-policy`/`inline-signing` support + `victor backup-keys`, and separate `lab` / hypervisor `extra_zones` with routed subnets, parent `NS` delegations, and multi-zone `/24` PTR generation.
10. **Slice D (Done):** Faithful takeover of a live setup: `carry_live_named_conf` / `carry_live_dhcpd_conf` carry unmodeled server config verbatim ([ADR 0004](adr/0004-carry-live-config-verbatim.md)), DHCP-registered (`dns: ddns`) hosts, per-host TTL/PTR, SOA timers and zone file names, verbatim dhcpd host statements. Import + build reproduce the live configuration of both servers with no differences.
11. **Slice E (Done):** `import_live_design` (default off) reads the live BIND options, zone statements, unmanaged zones, DHCP options, PXE rules and lab subnets into `network.yaml`, so the templates render them ([ADR 0005](adr/0005-import-live-design.md)).
