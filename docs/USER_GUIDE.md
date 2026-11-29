# Victor User Guide

> *"I'm Victor. I fix messy DNS & DHCP."*

This guide walks through setting up **Victor** for a dual-server SLES 15 homelab running **BIND9 (`named.service`)**, **ISC DHCP (`dhcpd.service`)**, and **AdGuard Home** across a shared `/23` LAN subnet (`main` + `lab` zones).

---

## 1. Prerequisites & Server Preparation

### Workstation
- Python 3.12+ (or [`uv`](https://docs.astral.sh/uv/))
- `git` and `ssh` (`~/.ssh/config` supports `HostName`, `Port`, `User`, `IdentityFile`, and `ProxyCommand`; `ProxyJump` and `Include` are not parsed by Paramiko). Host keys must exist in `~/.ssh/known_hosts` unless `strict_host_key_checking: false` is set in `victor.yaml`.
- Optional: Podman or Docker (for container validation during `victor build`; Victor prefers a reachable Podman runtime) and `nmap` (for `victor discover --scan`)

### Target SLES 15 Servers (Primary & Secondary NUC)
If Victor connects as a non-root SSH user with `use_sudo: true`:
- Single commands run as `sudo -n <command>` (including `rndc`, `named-checkconf`, `named-checkzone`, `dhcpd`, `systemctl`, `ss`, `cp`, `rm`, `base64`, `find`).
- Compound commands containing shell operators (`&&`, `||`, `;`, `|`, `>`, `<`, `*`, `$`) run as `sudo -n sh -c '...'`.

Verify the exact binary paths on your SLES 15 servers (`command -v sh cp rm base64 find rndc named-checkconf named-checkzone dhcpd systemctl ss`) and configure `/etc/sudoers.d/victor` accordingly:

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
  /usr/bin/cp *, \
  /usr/bin/rm -f *, \
  /usr/bin/rm -rf /tmp/victor-stage.*, \
  /usr/bin/base64 *, \
  /usr/bin/find /etc/named.d *, \
  /usr/bin/find /var/lib/named *, \
  /usr/sbin/ss -tulnp, \
  /bin/sh -c *, \
  /usr/bin/sh -c *
```

> **Security Note:** Granting `sh -c *`, `cp *`, `rm -f *`, or `base64 *` is effectively root-equivalent (`base64` can read private keys, `rm` can delete system files), so restrict the `victor` SSH account to a dedicated key (`from="..."`, `no-port-forwarding`, `no-X11-forwarding`) or run Victor over root SSH from a trusted management host. Also update the `find /etc/named.d *`, `find /var/lib/named *`, and `systemctl reload-or-restart`/`restart` service names in sudoers if you customize `named_include_dir`, `named_data_dir`, `named_service`, or `dhcpd_service` in `victor.yaml`.
> **SLES 15 Note:** SLES 15 often runs `dhcpd` chrooted under `/var/lib/dhcp/` and requires `DHCPD_INTERFACE` in `/etc/sysconfig/dhcpd`. Victor checks both standard and chrooted lease paths automatically.

---

## 2. Install & Initialize Your GitOps Repository

Install `victor` globally from source or a release wheel so `victor` works inside any workspace folder:

```bash
uv tool install /path/to/victor   # or: uv tool install victor-*.whl
mkdir homelab-dns && cd homelab-dns
git init
victor init .
```

To install directly on SLES 15 from an RPM package registry (self-contained Python 3.12 bundle under `/usr/lib/victor`, zero system Python dependencies). On the first install, trust the repository signing key with `--gpg-auto-import-keys` (or accept it interactively when prompted; if individual RPM signing is disabled, `zypper` verifies packages through the signed repository metadata over HTTPS), or extract the standalone `victor-*-linux-x86_64.tar.gz` release tarball:

```bash
zypper addrepo https://<git-host>/api/packages/<owner>/rpm.repo
zypper --gpg-auto-import-keys refresh
zypper install victor
```

(`victor init` creates `.gitignore`, `victor.example.yaml`, `victor.yaml`, `snapshots/`, `inventory/`, and `generated/`.)

Edit `victor.yaml` with your subnet, domains (`main_domain`, `lab_domain`), `ddns_zones`, optional `extra_zones` (separate zones for hypervisors/labs such as `vmhost.lab.example.home` with routed VM `subnets` that Victor uses for host validation, BIND ACLs, auto-generated parent `NS` delegations, and `/24` reverse PTR zones), and `servers` (`primary` and `secondary`). If `host` is an SSH alias (e.g., `homelab-primary`), also set `ip: 192.168.0.2` so template generators know each server's LAN IP. To accept an unknown host key on first connect (not recommended for production), set `strict_host_key_checking: false` under the server entry; otherwise populate `~/.ssh/known_hosts` with `ssh-keyscan` first. Each server also supports `command_timeout` (default `60` seconds), applied as an inactivity timeout on SSH/SFTP reads and as a bounded deadline when waiting for remote command exit status.

Verify dependencies and SSH connectivity:

```bash
victor doctor --config victor.yaml
```

---

## 3. Pull Live Configs & Audit Current Wiring

Pull a safe snapshot from both servers (Victor automatically runs `rndc freeze`/`thaw` around primary DDNS zones; follows `named.conf`, `dhcpd.conf`, and zone `$INCLUDE` files; skips `.jnl`/`.key`/`.private`/`.state`/`.jbk`/`.signed`/`*tsig*` artifacts including legacy `K*.key` zone includes; exempts declared zone files and zone `$INCLUDE` files from secret scrubbing while scrubbing inline `secret ...;` values everywhere else). Connecting as a non-root user with `use_sudo: false` will fail with pull errors/warnings on root-only paths rather than silently treating them as missing:

```bash
victor pull --commit
```

To back up DNSSEC signing keys (`K*.private`, `K*.key`, `K*.state`, `dsset-*`), TSIG keys, and `/etc/rndc.key` **outside** your Git workspace (`chmod 0700`/`0600`, defaulting to `~/.local/share/victor/key-backups/<project>/`), run:

```bash
victor backup-keys
```

By default `victor pull` exits non-zero without advancing `snapshots/LATEST` (or committing) if any server fails completely; pass `--allow-partial` to accept and advance `LATEST` for a partial multi-server pull when at least one server succeeds.

Audit the pulled configs offline (and optionally run live remote checks with `--live`):

```bash
victor audit
victor audit --live
```

Review any `FAIL` or `WARN` items (such as AdGuard forwarder port mismatches, secondary `dhcpd.conf` `mclt`/`split` bugs, split-horizon duplicate zones across BIND9 `view` blocks via `bind.views.duplicate_zones`, `victor.yaml` vs `inventory/network.yaml` drift, or reservation drift between primary and secondary).

---

## 4. Bootstrap YAML Source of Truth & `/23` Rooms

Import your existing static DHCP reservations, DNS `A`/`CNAME`/extra records, dynamic pools, and SOA metadata into `inventory/*.yaml`:

```bash
victor import
```

> **Zone `$INCLUDE` & split-view notes:** `victor import` refuses to import a zone whose `$INCLUDE` files are missing from the snapshot (for legacy `K*.key` includes skipped by `victor pull`, inspect `bind.zonefile.<zone>.legacy_dnskey` in `victor audit` and migrate to `dnssec-policy`, or pass `--allow-missing-includes` to import anyway). Victor also models one view per zone: if `named.conf` declares the same zone in multiple `view` blocks, `victor import` uses the first view declaration and emits a warning.

> Active `DHCID` dynamic DDNS lease records are intentionally excluded from `inventory/hosts.yaml` and preserved dynamically per [ADR 0002](adr/0002-bind9-ddns-freeze-thaw.md).

Define soft IP blocks per room within your `/23` subnet:

```bash
victor room add core 192.168.0.1 192.168.0.19 --description "Network & DNS/DHCP infra"
victor room add office 192.168.0.20 192.168.0.49 --description "Office workstations"
victor room add living-room 192.168.0.50 192.168.0.79 --description "Media & living room"
victor room add lab 192.168.1.10 192.168.1.79 --zone lab --description "Homelab cluster"
victor room list
```

Add or update hosts using smart room IP allocation:

```bash
victor host add workstation --mac aa:bb:cc:dd:ee:21 --room office
victor host list
```

---

## 5. Reconcile LAN Discoveries Safely

After pulling fresh leases and ARP tables (`victor pull`), reconcile unknown, returning, or offline devices:

```bash
victor discover --dry-run
victor discover            # or add --scan for active nmap sweep, --keep-active to preserve active hosts, --all for full table
```

- Unknown devices are added with `status: pending` (never immediately altering static configs).
- Unseen active hosts with an IP on the main LAN can transition to `offline` when the snapshot contains observations and both leases and neighbor tables are available from every configured server. They keep their reserved IPs. Routed hosts retain their status when unseen.
- Lease and neighbor observations use the snapshot capture time, and an active scan uses its own observation time. Expired leases are ignored, and older observations cannot override a more recent discovery decision.
- Promote or retire `pending` hosts explicitly:

```bash
victor host list --status pending
victor host promote smart-tv --room living-room
victor host retire old-device
```

Commit `inventory/*.yaml` changes to Git and push to your Git remote.

---

## 6. Build, Validate & Deploy Safely

Always run `victor pull` before rebuilding so `victor build` computes monotonic SOA serials and preserves recent live DDNS records cleanly. Generate deterministic primary and secondary configs (`named.conf` including any `acl`, `logging`, `controls`, `statistics-channels`, `allow-query`/`allow-recursion`, and `dnssec-policy` blocks, `/etc/named.d/victor-zones.conf` with per-zone `dnssec-policy`/`key-directory`/`inline-signing`, `main`, `lab`, `extra_zones`, and `/24` reverse PTR zones, and `dhcpd.conf`):

```bash
victor pull
victor build --require-validation  # Require every BIND9 and DHCP syntax check.
```

> **Important (`named.conf` & zone `$INCLUDE` flattening):** `victor build` renders `/etc/named.conf` wholesale from Victor's modeled options, `acl`/`logging`/`controls`/`statistics-channels`/`dnssec-policy` blocks, DDNS & rndc key includes, and `victor-zones.conf` include. Other unmodeled top-level statements (such as `managed-keys`, `server`, or custom SLES `/etc/named.conf.include` directives) are not preserved, and imported zone `$INCLUDE` records are flattened inline into generated master zone files (dropping `$INCLUDE` directives while leaving old server include files untouched and unused after deploy). For legacy `K*.key` DNSSEC includes skipped during `victor pull`, migrate to `dnssec-policy` and update records in `inventory/network.yaml` rather than editing old include files on the host — always inspect `victor deploy --dry-run` carefully before applying.

Use a dedicated build output directory, or choose an output path whose server directories are already tracked in Victor’s build manifest. Victor refuses to replace server directories containing unowned files.

On macOS, start an initialized Podman VM with `podman machine start` and check connectivity with `podman info` before running container validation.

Preview diffs against the live servers, then deploy with automatic backup (including on-host primary key backups to `<backup_dir>/keys/`), pre-flight validation, `rndc freeze/thaw` (BIND9 re-signs `inline-signing` zones automatically on thaw/reload), smoke tests, and auto-rollback:

```bash
victor deploy --dry-run
victor deploy
```

Useful deploy flags:
- `--force-reload`: back up, reload `named.service`, and restart `dhcpd.service` even if no files changed.
- `--allow-unvalidated`: deploy a build marked unvalidated (`victor build --no-validate` or skipped validators using local tools, Podman, or Docker; blocked by default).
- `--smoke-domain <domain>`: override the domain queried via `dig` for the AdGuard upstream smoke test (default `.`).
- `--no-freeze` **(DANGEROUS)**: skips `rndc freeze`/`thaw` around DDNS zones. Unflushed `.jnl` leases can be lost and overwriting an active journal file can desynchronize BIND9. Use only when DDNS is not actively writing.
