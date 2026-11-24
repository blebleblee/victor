# Victor User Guide

> *"I'm Victor. I fix messy DNS & DHCP."*

This guide walks through setting up **Victor** for a dual-server SLES 15 homelab running **BIND9 (`named.service`)**, **ISC DHCP (`dhcpd.service`)**, and **AdGuard Home** across a shared `/23` LAN subnet (`main` + `lab` zones).

---

## 1. Prerequisites & Server Preparation

### Workstation
- Python 3.12+ (or [`uv`](https://docs.astral.sh/uv/))
- `git` and `ssh` (`~/.ssh/config` aliases work automatically)
- Optional: `docker` (for container validation during `victor build`) and `nmap` (for `victor discover --scan`)

### Target SLES 15 Servers (Primary & Secondary NUC)
If Victor connects as a non-root SSH user with `use_sudo: true`, grant passwordless `sudo -n` for the exact service/config commands Victor uses:

```sudoers
# /etc/sudoers.d/victor
victor ALL=(root) NOPASSWD: \
  /usr/sbin/rndc freeze *, \
  /usr/sbin/rndc thaw *, \
  /usr/sbin/named-checkconf *, \
  /usr/sbin/named-checkzone *, \
  /usr/sbin/dhcpd -t *, \
  /usr/bin/systemctl is-active *, \
  /usr/bin/systemctl reload-or-restart named.service, \
  /usr/bin/systemctl restart dhcpd.service, \
  /usr/bin/mkdir -p /var/backups/victor/*, \
  /usr/bin/mkdir -p /etc/named*, \
  /usr/bin/mkdir -p /var/lib/named/*, \
  /usr/bin/cp *, \
  /usr/bin/rm -f *, \
  /usr/sbin/ss -tulnp
```

> **Note:** SLES 15 often runs `dhcpd` chrooted under `/var/lib/dhcp/` and requires `DHCPD_INTERFACE` in `/etc/sysconfig/dhcpd`. Victor checks both standard and chrooted lease paths automatically.

---

## 2. Initialize Your GitOps Repository

```bash
mkdir homelab-dns && cd homelab-dns
git init
uv run victor init .
```

Edit `victor.yaml` with your subnet, domains (`main_domain`, `lab_domain`), `ddns_zones`, and `servers` (`primary` and `secondary`). If `host` is an SSH alias (e.g., `homelab-primary`), also set `ip: 192.168.0.2` so template generators know each server's LAN IP.

Verify dependencies and SSH connectivity:

```bash
uv run victor doctor --config victor.yaml
```

---

## 3. Pull Live Configs & Audit Current Wiring

Pull a safe snapshot from both servers (Victor automatically runs `rndc freeze`/`thaw` around primary DDNS zones and skips `.jnl` and `.key` secrets):

```bash
uv run victor pull --commit
```

Audit the pulled configs offline (and optionally run live remote checks with `--live`):

```bash
uv run victor audit
uv run victor audit --live
```

Review any `FAIL` or `WARN` items (such as AdGuard forwarder port mismatches, secondary `dhcpd.conf` `mclt`/`split` bugs, or reservation drift between primary and secondary).

---

## 4. Bootstrap YAML Source of Truth & `/23` Rooms

Import your existing static DHCP reservations, DNS `A`/`CNAME`/extra records, dynamic pools, and SOA metadata into `inventory/*.yaml`:

```bash
uv run victor import
```

> Active `DHCID` dynamic DDNS lease records are intentionally excluded from `inventory/hosts.yaml` and preserved dynamically per [ADR 0002](adr/0002-bind9-ddns-freeze-thaw.md).

Define soft IP blocks per room within your `/23` subnet:

```bash
uv run victor room add core 192.168.0.1 192.168.0.19 --description "Network & DNS/DHCP infra"
uv run victor room add office 192.168.0.20 192.168.0.49 --description "Office workstations"
uv run victor room add lab 192.168.1.10 192.168.1.79 --zone lab --description "Homelab cluster"
uv run victor room list
```

Add or update hosts using smart room IP allocation:

```bash
uv run victor host add workstation --mac aa:bb:cc:dd:ee:21 --room office
uv run victor host list
```

---

## 5. Reconcile LAN Discoveries Safely

After pulling fresh leases and ARP tables (`victor pull`), reconcile unknown, returning, or offline devices:

```bash
uv run victor discover --dry-run
uv run victor discover            # or add --scan for active nmap sweep
```

- Unknown devices are added with `status: pending` (never immediately altering static configs).
- Unseen `active` hosts transition to `status: offline` and **keep their reserved IPs**.
- Promote or retire `pending` hosts explicitly:

```bash
uv run victor host list --status pending
uv run victor host promote smart-tv --room living-room
uv run victor host retire old-device
```

Commit `inventory/*.yaml` changes to Git and push to your Gitea remote.

---

## 6. Build, Validate & Deploy Atomically

Generate deterministic primary and secondary configs (`named.conf`, `/etc/named.d/victor-zones.conf`, `main`, `lab`, and `/24` reverse PTR zones, and `dhcpd.conf`):

```bash
uv run victor build
```

Preview diffs against the live servers, then deploy with automatic backup, pre-flight validation, `rndc freeze/thaw`, smoke tests, and auto-rollback:

```bash
uv run victor deploy --dry-run
uv run victor deploy
```
