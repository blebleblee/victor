# ADR 0003: Staged SSH Deployment with Pre-Flight Checks and Auto-Rollback

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

Broken DNS or DHCP configurations on a home network immediately disrupt internet resolution and LAN connectivity across all devices.

## Decision

Deployments follow a staged pipeline with best-effort rollback:
1. Read live files read-only (including DDNS splice preview), show unified diffs, and require confirmation unless `--yes` is passed (`--dry-run` stops here without modifying servers or freezing DDNS).
2. Skip servers with zero file changes unless `--force-reload` is passed.
3. Freeze DDNS zones (both forward and reverse `.in-addr.arpa`), re-check/splice any live `DHCID` updates added since preview (re-prompting for confirmation if the zone changed while zones are frozen until confirmed or cancelled), create timestamped backups of each replaced target file (plus `/etc/sysconfig/dhcpd`) under `/var/backups/victor/<deploy_id>/`, upload staged configs via SFTP (`mktemp -d /tmp/victor-stage.XXXXXX`), and run native validators (`named-checkconf`, `named-checkzone`, `dhcpd -t`) before swapping live files.
4. Copy staged files into live paths one at a time (secondary, then primary), `rndc thaw` / reload `named.service`, and restart `dhcpd.service`.
5. Confirm authoritative SOA answers for managed zones and check that served serials have reached the deployment serials when the primary is included. Query upstream DNS through the local resolver.
6. If any swap, reload, or smoke check fails, immediately re-freeze DDNS zones, restore backup files (bumping SOA serial above the failed deploy serial so secondaries re-sync), thaw zones, and reload services.

## Consequences

- **Positive:** Staging and validation reduce downtime. A failed rollback can require manual recovery.
- **Negative:** Requires root SSH access or non-interactive `sudo` (`sh -c *`, `cp *`, `rm -f *`, `base64 *`, which is effectively root-equivalent — lock down the `victor` SSH key per `USER_GUIDE.md`; replacing this with a restricted remote helper script is a future improvement).
