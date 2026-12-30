# ADR 0005: Render the Live Design From Templates

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

ADR 0004 copies the live `named.conf` and `dhcpd.conf` verbatim. That is exact, but the copies are edited by hand: a new lab network needs the same change in four files (two servers, BIND and DHCP). Victor's templates could not replace them, because they did not know the options, zone statements, empty zones, boot rules and lab subnets that the servers use.

## Decision

A new opt-in setting, `network.import_live_design` (default off). `victor import` reads both servers' live files and stores the design in `inventory/network.yaml`; `victor build` renders it from the templates.

1. **Rules are stored once.** The statements that all managed zones share (`servers.<name>.zone_statements`) and the shape of a lab's DHCP subnet (`dhcp.lab_subnets`: router, first and last pool address) are one entry each. A zone or subnet that breaks its rule is reported at import, because the build would straighten it.
2. **What differs between the servers** is under `servers.<name>`: the BIND `options` block, includes, unmanaged zones, `ddns_primary` and the failover port. Everything else is shared.
3. **Options and boot rules stay as text.** BIND options, global DHCP options and the PXE `if`/`elsif`/`else` rules are kept as statements, in order. Modelling each one would add many fields and no safety: `named-checkconf` and `dhcpd -t` check them.
4. The host reservations stay in `paths.dhcpd_include` and the data files of unmanaged zones are carried as in ADR 0004. A `carry_live_*` setting wins over this one for its file.

## Consequences

- **Positive:** A new lab is one `extra_zones` entry in `inventory/network.yaml`; the BIND zones on both servers, the DHCP zone statements and the DHCP subnet follow from it.
- **Negative:** Comments and layout of the live files are lost, and all zones are written into `named.conf` in Victor's order. The first deploy therefore changes the text of the files, though not their statements.
- Not kept, and reported at import: `group` and `shared-network` blocks, other `dhcpd.conf` includes, subnets that belong to no zone.
