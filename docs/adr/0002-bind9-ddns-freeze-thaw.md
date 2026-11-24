# ADR 0002: BIND9 Dynamic Zones via `rndc freeze` / Preserve / `rndc thaw`

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

ISC DHCP dynamically updates BIND9 zones (DDNS) for dynamic pool clients while static hosts and DHCP static reservations must also resolve in the main zone and `lab` subzone. BIND9 maintains dynamic updates in binary `.jnl` journal files and periodically writes them back to zone files. Overwriting a live dynamic zone file directly causes journal mismatches or lost dynamic DNS leases.

## Decision

When pulling or deploying a DDNS-enabled zone:
1. Run `rndc freeze <zone>` (flushing `.jnl` into the zone text file and pausing DDNS writes).
2. Read the frozen zone text to preserve active dynamic lease records (`DHCID` / non-inventory dynamic entries) when syncing or snapshotting.
3. Write the updated static + preserved dynamic zone file with an incremented SOA serial.
4. Run `named-checkzone` and then `rndc thaw <zone>` (resuming DDNS cleanly).

## Consequences

- **Positive:** Preserves single-zone ergonomics (main + `lab`) with full DDNS support while keeping readable zone files tracked in Gitea.
- **Negative:** Requires working `rndc` access on the primary DNS server during pull/deploy and careful serial/lease preservation logic covered by unit and Docker integration tests.
