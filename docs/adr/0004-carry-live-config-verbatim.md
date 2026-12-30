# ADR 0004: Carry Unmodeled Live Server Config Verbatim

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

ADR 0001 renders every production file from Jinja2 templates. The live `named.conf` and `dhcpd.conf` on the two servers contain much that Victor does not model (`managed-keys`, `server` statements, SLES include files, root hints and RFC 1918 empty zones, failover and option details, per-host dhcpd statements). Rendering them from templates drops or rewrites those parts, so the first `victor deploy` would change the running setup in ways that are hard to review. A takeover is only safe when the first deploy is a no-op.

## Decision

Two opt-in `victor.yaml` settings, `network.carry_live_named_conf` and `network.carry_live_dhcpd_conf` (default off):

1. `victor import` copies each server's `named.conf`, its include files and the data files of unmanaged zones, and a `dhcpd.conf` without `host` blocks, to `inventory/carried/<server>/`, tracked in Git.
2. `victor build` writes carried files unchanged. Victor still owns and renders the managed zone files and the DHCP host reservations (into `paths.dhcpd_include`, which the carried `dhcpd.conf` must include).
3. Build refuses when the carried config and the inventory disagree: a managed zone missing from the carried `named.conf` (or, on the primary, pointing to another file), or a carried `dhcpd.conf` without the reservations include.
4. Key material is never carried (file names `*.key`, `*.private`, `*.state`, `rndc.key`; contents with `secret "`, private-key blocks); load and save both refuse it.

Import also records the per-record details needed for an exact match (`dns: ddns` hosts, TTLs, PTR presence, SOA timers, zone file names, verbatim dhcpd host statements).

## Consequences

- **Positive:** Adoption starts from a zero diff (verified against the 10 Dec 2026 snapshot of both servers), so the first deploy only exercises the pipeline. Hosts and zones are still managed through the YAML inventory.
- **Negative:** Carried files are edited by hand and are not schema-validated; only the native validators (`named-checkconf`, `dhcpd -t`) check them. Primary and secondary carried files can drift from each other, and audit does not yet compare them. Templates remain the path for new setups; moving a carried setup onto templates later is a separate migration.
