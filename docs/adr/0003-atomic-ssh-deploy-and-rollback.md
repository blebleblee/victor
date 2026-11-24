# ADR 0003: Atomic SSH Deployment with Pre-Flight Checks and Auto-Rollback

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

Broken DNS or DHCP configurations on a home network immediately disrupt internet resolution and LAN connectivity across all devices.

## Decision

All deployments follow a strict transactional pipeline:
1. Show unified diff and require confirmation unless `--yes` is passed (supports `--dry-run`, which leaves live servers and DDNS zones untouched).
2. On servers with changed files, create timestamped backups of each target BIND9/ISC DHCP file being replaced (plus `/etc/sysconfig/dhcpd`) under `/var/backups/victor/<deploy_id>/` before modifying anything.
3. Upload new configs to temporary staging paths (`mktemp -d /tmp/victor-stage.XXXXXX`) and run native validators (`named-checkconf`, `named-checkzone`, `dhcpd -t`) on the target servers before swapping live files.
4. Freeze DDNS zones (both forward and reverse `.in-addr.arpa`), splice any newly created live `DHCID` records, swap files, `rndc thaw` / reload `named.service`, and restart `dhcpd.service` (secondary + primary).
5. Run post-deploy DNS smoke queries (`dig` against primary, secondary, and external/root query via AdGuard forwarder).
6. If any swap, reload, or smoke check fails, immediately re-freeze DDNS zones, restore backup files (bumping SOA serial if needed so secondaries re-sync), thaw zones, and reload services.

## Consequences

- **Positive:** Minimizes network downtime and ensures broken configs never stay active.
- **Negative:** Requires non-interactive `sudo` (scoped to backup/swap/check/reload commands) or root SSH access on both servers.
