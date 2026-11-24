# ADR 0003: Atomic SSH Deployment with Pre-Flight Checks and Auto-Rollback

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

Broken DNS or DHCP configurations on a home network immediately disrupt internet resolution and LAN connectivity across all devices.

## Decision

All deployments follow a strict transactional pipeline:
1. Show unified diff and require confirmation unless explicitly confirmed (supports `--dry-run`).
2. Create timestamped backups of current SLES 15 BIND9 (`/etc/named.conf`, `/etc/named.d/`, `/var/lib/named/`) and ISC DHCP (`/etc/dhcpd.conf`, `/etc/sysconfig/dhcpd`) files on both primary and secondary servers before modifying anything.
3. Upload new configs to staging paths and run native validators (`named-checkconf`, `named-checkzone`, `dhcpd -t`) on the target servers before swapping live files.
4. Swap files, `rndc thaw` / reload `named.service`, and restart `dhcpd.service` (secondary + primary).
5. Run post-deploy DNS smoke queries (`dig` against primary, secondary, and external query via AdGuard forwarder).
6. If any validation, reload, or smoke check fails, immediately restore the backup files and reload services.

## Consequences

- **Positive:** Minimizes network downtime and ensures broken configs never stay active.
- **Negative:** Requires non-interactive `sudo` (scoped to backup/swap/check/reload commands) or root SSH access on both servers.
