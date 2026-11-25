# ADR 0001: Structured YAML Inventory in Git as Source of Truth

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

Hand-edited BIND9 zone files and ISC DHCP `dhcpd.conf` files drift over time, especially when primary and secondary DHCP servers must be updated manually and rooms share a `/23` subnet. Surgical regex/line patching of legacy config files is fragile and hard to test.

## Decision

Victor uses schema-validated YAML files tracked in Git (pushed to your Git remote) as the single Source of Truth for:
- Global network topology (`/23` subnet, zones, DNS/DHCP service parameters, AdGuard upstream addresses)
- Room definitions (soft IP ranges, descriptions, overflow rules)
- Host inventory (MACs, IPs, hostnames, zone membership, static/reserved/dynamic mode, lifecycle status)

Existing live server configs are imported once (and audited on pull) into this YAML structure, and all production BIND9 and ISC DHCP files are deterministically rendered from Jinja2 templates.

## Consequences

- **Positive:** Schema validation (Pydantic v2) catches duplicate IPs, MACs, and invalid hostnames before any config is generated. Git history shows clean human-readable diffs per device/room change.
- **Negative:** Initial adoption requires parsing existing messy configs cleanly and ensuring templates support every required BIND9/ISC DHCP option.
