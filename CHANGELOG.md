# Changelog

All notable changes to Victor are documented in this file.

## [Unreleased]

### Fixed
- **BIND9 `dnssec-validation` & release workflow reliability (`src/victor/inventory.py`, `src/victor/importer.py`, `src/victor/build.py`, `src/victor/templates/named.conf.j2`, `.github/workflows/release.yml`):**
  - Preserved `options { dnssec-validation auto|yes|no; }` from pulled `named.conf` configs into `inventory/network.yaml` and rendered it in `named.conf.j2` (defaulting to `auto`).
  - Updated `.github/workflows/release.yml` to create/upload Release assets before Gitea Package Registry RPM upload, and skip the Gitea RPM registry cleanly with a warning when `VICTOR_RELEASE_TOKEN` is unset or on `github.com`.

## [0.2.1] - 2026-11-26

### Added
- **Full `named.conf` block & option preservation (`src/victor/parsers/bind.py`, `src/victor/inventory.py`, `src/victor/importer.py`, `src/victor/build.py`, `src/victor/templates/named.conf.j2`):**
  - Parsed, imported into `inventory/network.yaml`, rendered on both primary & secondary, and validated top-level `acl`, `logging`, `controls`, and `statistics-channels` blocks along with `options` `allow-query` / `allow-recursion` and additional key includes (e.g. `/etc/rndc.key`), synthesizing dummy key files for referenced key names during local/Docker `named-checkconf`.
- **BIND9 zone integrity audits (`src/victor/audit_bind.py`):**
  - Added `bind.zonefile.<zone>.occluded_records` (`FAIL`) to flag non-delegation, non-glue records in a parent zone shadowed by an authoritative child zone hosted on the same server, and `bind.zonefile.<zone>.out_of_zone` (`WARN`) to flag out-of-zone records ignored by BIND.

### Fixed
- **DHCP global routers, `discover` gateway filtering & Rich MAC rendering (`src/victor/parsers/dhcpd.py`, `src/victor/importer.py`, `src/victor/discovery.py`, `src/victor/cli.py`, `src/victor/deploy.py`):**
  - Parsed top-level global `option routers` statements outside `subnet { ... }` and fell back to them during `victor import` when a subnet has no per-subnet `option routers`.
  - Skipped adding the configured `network.gateway` IP as a `new_pending` device in `victor discover` when no explicit gateway host entry exists.
  - Disabled Rich emoji shortcode expansion on the shared CLI `Console(emoji=False)` so `:cd:` in MAC addresses is never rendered as `💿`.
  - Clarified the `victor deploy` unvalidated-manifest error message to cover both `--no-validate` and missing local/Docker validators, and fixed stale `victor build` command-hint snippets in `docs/USER_GUIDE.md`.

## [0.2.0] - 2026-11-25

### Added
- **BIND9 DNSSEC (`dnssec-policy` / `inline-signing`) & off-Git key backup (`src/victor/parsers/bind.py`, `src/victor/inventory.py`, `src/victor/importer.py`, `src/victor/audit.py`, `src/victor/build.py`, `src/victor/pull.py`, `src/victor/deploy.py`, `src/victor/cli.py`):**
  - Parsed top-level `dnssec-policy` blocks and per-zone `dnssec-policy`, `key-directory`, and `inline-signing` directives; imported and rendered them cleanly in `named.conf.j2` and `named_zones.conf.j2` so BIND9 signs unsigned zones automatically while Victor keeps only unsigned zone files in Git.
  - Added offline/live DNSSEC audit checks (referenced policy definition, `inline-signing yes;` on static DNSSEC-signed zones, legacy inline `DNSKEY` detection, on-host `K*.private` presence, and live `dig DNSKEY`).
  - Added `victor backup-keys` (`backup_dnssec_keys`, `chmod 0700`/`0600` outside Git with workspace warning) and automatic primary key archival into `{backup_dir}/keys/` during `victor deploy`.
- **Upgrade Note — Strict Host Zone Validation:** Existing `inventory/hosts.yaml` entries referencing an unknown `zone` now raise a validation error on load instead of silently dropping records at build time; update unknown zones to `main`, `lab`, or declare them under `network.extra_zones` / `network.zones`.
- **Separate hypervisor/lab zones & routed subnets (`src/victor/config.py`, `src/victor/inventory.py`, `src/victor/hosts.py`, `src/victor/importer.py`, `src/victor/audit.py`, `src/victor/build.py`, `src/victor/deploy.py`):**
  - Added `network.extra_zones` (`HypervisorZoneConfig`: `domain`, `subnets`, `ddns_enabled`, `delegated_from`) and relaxed `HostEntry.zone` beyond `main`/`lab` so dedicated zones such as `lab.example.home` and `vmhost.lab.example.home` (with routed VM subnets like `192.168.50.0/24`) are imported, audited, validated for host allocation, assigned multi-zone `/24` reverse PTR zones, given automatic deduplicated parent `NS` delegations, and smoke-tested on deploy.

### Security & Safety
- **Privileged SSH/SFTP & pull hardening (`src/victor/transport.py`, `src/victor/pull.py`, `src/victor/config.py`, `src/victor/cli.py`):**
  - Wrapped compound shell commands (`&&`, `||`, `;`, `|`, `>`, `<`, `*`, `$`) in `sudo -n sh -c '...'` so backup, swap, and key-staging commands run privileged end-to-end.
  - Added `sudo -n` fallbacks (`sh -c 'test -e/-d ... && echo Y || echo N'`, `base64`, `find`) for SFTP `file_exists`, `is_dir`, `read_bytes`, and `list_files_recursive` when reading root-only files such as `/etc/named.conf`; restricted `file_exists`/`is_dir`/`list_files_recursive` to treat only `ENOENT`/`FileNotFoundError` as missing (raising sudo refusals, `sudo find` failures, timeouts, and I/O errors so deploy aborts before backup).
  - Drained `stdout` and `stderr` concurrently in `ParamikoTransport.run`, enforced `command_timeout` (default `60.0s`) across stream reads and remote exit-status waits, and automatically closed/reopened poisoned or timed-out SFTP sessions on the next file operation.
  - Hardened `_rollback_server`, `deploy_workspace` cleanup, and `pull` thaw cleanup to catch `(OSError, paramiko.SSHException)` per remote call so a timeout on one zone or server never aborts rolling back secondary servers, thawing remaining zones, or closing transports (keeping `rolled_back=True` if a skipped SOA serial bump still falls back cleanly to `cp -p`).
  - Rejected newlines, control characters, semicolons, quotes, or unbalanced braces in free-form inventory tokens while permitting `/` in `ZoneExtraRecord.owner` (e.g., RFC 2317 classless reverse records like `0/26`).
  - Excluded ephemeral `discover` churn (`last_seen`, `active`/`offline` toggles, and unreserved `mode="dynamic"` hosts) from build-manifest `inventory_sha256` staleness checks, and moved backup pruning outside the deploy swap/rollback `try` block so pruning errors never roll back a succeeded deploy.
  - Redacted inline secrets across every non-zone text file pulled from servers regardless of include/directory queue order (including UTF-16 BOM files and preserving arbitrary non-UTF-8 bytes in comments), resolved included zone paths using the root `named.conf` `directory` directive, and fixed the POSIX shell key-backup loop (`[ -e "$f" ] || continue ... || exit 1; done; true`) so missing optional keys don't warn falsely while real `cp` failures exit non-zero.
  - Caught `KeyboardInterrupt` during post-success backup retention pruning cleanly without crashing, increased secondary `dig SOA` smoke-test retries to ~10.5s total backoff, split `victor.audit` into focused `audit_models`/`audit_bind`/`audit_dhcp`/`audit_live` modules, and pinned CI GitHub Actions plus the `bind9`, `dhcpd`, and SLES `bci-base` container images by immutable SHA/digest.
  - Added collision-resistant timestamp directory allocation (`-2`, `-3`, ...) across `victor pull`, `victor backup-keys`, and `victor deploy`, plus post-success `/var/backups/victor` retention pruning (`backup_retention=10` default).
  - Consolidated shared reverse-subnet CIDR derivation and secret/journal skip filters into `victor.config`, and modularized `deploy_workspace` into focused phase helpers.
  - Followed `named.conf` `include` paths outside `named_include_dir` (and zone files outside `named_data_dir`) during `victor pull`, prevented `LATEST` from advancing (and exited non-zero without `--allow-partial`) when per-file reads fail, used `git commit --only` on snapshot commits so unrelated staged files are not included, and added `--allow-partial` for partial multi-server pulls.
- **Validation, CI & SLES 15 RPM Packaging (`src/victor/build.py`, `src/victor/deploy.py`, `packaging/`, `.github/workflows/`):**
  - Switched Docker validation (`named-checkconf`, `named-checkzone`, `dhcpd -t`) from `-v` host bind mounts to in-memory tar streaming over `docker run -i --entrypoint sh` (`tar -xf -`, passing `stdin_bytes` uniformly through `LocalCommandRunner`), ensured `<named_data_dir>/{master,slave}` directories are created/included in both Docker/local validation stages and `_run_remote_validation` (fixing secondary `named-checkconf -t`), recorded `config_sha256`, `inventory_sha256`, and `managed_hostnames` in `build-manifest.json` so `deploy` rejects stale builds, and accurately set `validation_passed` to `False` when all native/Docker validators are skipped.
  - Added self-contained SLES 15.6 bundle & RPM packaging (`packaging/victor.spec` with `BuildArch: x86_64`, `%license`, and `%global __os_install_post %{nil}`, pinned `uv` + SHA-256 verification, `zypper` exit `106` / `container-suseconnect` handling, and isolated `python -I` + `site.addsitedir` launcher in `packaging/build-sles-bundle.sh`, `packaging/victor.sudoers`), consolidated `.github/workflows/release.yml` into a single `release` job gated on `docker-integration` before publishing to Gitea Releases + RPM package registry (`enable-cache: false`), enforced git-tag vs package-version parity, moved Gitea tokens into `curl -K` config files off CLI args, enabled `mypy` in `.pre-commit-config.yaml`, added optional `SLES_BUILDER_IMAGE` reuse, and expanded Docker integration coverage for `dnssec-policy` + `extra_zones`.
  - Restricted `servers.<name>` (and stale manifest pruning) to safe directory identifiers (`^[A-Za-z0-9_-]+$`), and added `command_timeout` and `strict_host_key_checking` to `victor init` example configs.
  - Defaulted `ParamikoTransport` to `RejectPolicy` against system and `~/.ssh/known_hosts` (`strict_host_key_checking: true`), and added `~/.ssh/config` `ProxyCommand` support.
- **Secret scrubbing (`src/victor/pull.py`, `src/victor/cli.py`, `src/victor/config.py`, `src/victor/importer.py`):**
  - Excluded `*tsig*`, `rndc.key`, `dhcpd.key`, `ddns.key`, `.key`, `.pem`, and BIND DNSSEC private/signed artifacts (`.private`, `.state`, `.jbk`, `.signed`) from pulled snapshots; followed `dhcpd.conf` `include` directives (and optional `ServerPaths.dhcpd_include`), and redacted both quoted and unquoted inline `secret ...;` values everywhere (including inside `#` comments, multiple keys per line, and included DHCP files) to `<REDACTED_BY_VICTOR>`.
  - Fixed `victor import` to recognize canonicalized FQDN zone owners (`host.domain.`) for static `A` hosts and `CNAME` aliases alongside unqualified relative owners.
  - Updated `victor init` to generate a workspace `.gitignore` excluding key material, `.env*`, `victor.local.yaml`, and `generated/`.

### Fixed
- **DHCP & BIND9 parser hardening (`src/victor/parsers/dhcpd.py`, `src/victor/parsers/bind.py`, `src/victor/pull.py`):**
  - Prevented infinite loops in `parse_dhcpd_conf` and `parse_dhcpd_leases` when nested `{ ... }` conditionals (e.g. PXE `if`/`else`, `on commit`) or unmatched `}` appear inside `host`, `pool`, `failover peer`, `zone`, `lease`, or top-level blocks, and parsed bare subnet-level `range` statements into implicit pools.
  - Recognized TTLs before arbitrary DNS RR types (such as `SSHFP`, `HTTPS`, `TLSA`, `DS`), exposed `extract_zone_includes` publicly, exempted pulled zone `$INCLUDE` files from inline secret scrubbing, followed nested zone `$INCLUDE`s in `victor pull`/`build`/`deploy` (resolving against live `named.conf`'s `directory` on deploy) and refused import on missing zone includes (with legacy `K*.key` migration guidance toward `legacy_dnskey`/`dnssec-policy`) unless `--allow-missing-includes` is passed, used stack-based cycle detection so repeated non-cyclic `$INCLUDE`s succeed, scoped `$TTL` per included file, lowercased `named.conf` zone keys, preserved split `view` declarations without silent overwrites, and preserved backslash/quote escapes in `dnssec-policy` strings.
- **Importer & builder record safety (`src/victor/importer.py`, `src/victor/build.py`):**
  - Qualified imported `primary_ns`, `admin_email`, and apex `nameservers` (plus inherited zone metadata in `victor build`) to trailing-dot FQDNs so relative names never leak across `lab`, `extra_zones`, or reverse zones.
  - Preserved cross-zone shared-IP `A` records as `ZoneExtraRecord` entries with a warning instead of silently dropping them, and surfaced zone-parser warnings and view-collision warnings during import.
- **DNSSEC audit & extra-zone IP allocation (`src/victor/audit_bind.py`, `src/victor/allocator.py`, `src/victor/hosts.py`, `src/victor/inventory.py`, `src/victor/config.py`, `src/victor/cli.py`):**
  - Updated DNSSEC audit rules to recognize built-in `dnssec-policy "none"`, treat `allow-update { none; };` as static rather than dynamic, check `inline-signing yes;` on static non-`none` zones rather than dynamic DDNS zones, and trigger `legacy_dnskey` on skipped legacy key zone `$INCLUDE` files.
  - Wired extra-zone routed subnets, `victor room add --zone <extra>` zone preservation/bounds, and `victor.yaml` server IPv4 reservations into host allocation, room summaries, and CLI commands.
  - Omitted ISC DHCP `failover peer` declarations during `victor build` when no dynamic DHCP pools are configured (satisfying `dhcpd -t` sanity checks), and passed `dhcp.failover.configured` in `victor audit` (`src/victor/audit_dhcp.py`) when neither server defines dynamic pools.
- **Transactional build & deploy correctness (`src/victor/build.py`, `src/victor/deploy.py`, `src/victor/templates/named_zones.conf.j2`):**
  - Bumped SOA serials above live primary serials for **all** modified primary zone files (including non-DDNS `lab`/`extra_zones`) so secondary AXFR always picks up same-day rebuilds without an intermediate `victor pull`.
  - Kept live `DHCID` splicing and live SOA serial bumping active even under `deploy --no-freeze`, while emitting an explicit danger warning in deploy results, CLI `--no-freeze` help text, and documentation.
  - Caught `KeyboardInterrupt` (Ctrl-C) during swap/reload/smoke-testing so live servers roll back cleanly instead of staying partially swapped.
  - Included secondary IPs in the key-less `allow-update` fallback in `named_zones.conf.j2` so ISC DHCP failover secondaries can send dynamic DNS updates cleanly.
  - Added backoff retries on secondary `dig SOA` smoke checks to avoid false rollbacks racing `AXFR` after primary reloads, and staged referenced `key_includes` outside `named_include_dir` before remote `named-checkconf -t`.
  - Staged `build_configs` output in a temporary directory and promoted only per-server subdirectories and `build-manifest.json` into `target_dir` after all validations pass (preserving unrelated files when `--output .` is used, while pruning stale server folders removed from `victor.yaml`).
  - Recorded `validation_passed` accurately (`False` when `--no-validate` is used) and enforced `build-manifest.json` presence, `validation_passed=True` (unless `--allow-unvalidated`), and per-file SHA-256 verification before deployment.
  - Fixed `_bump_zone_soa_serial` using a comment-aware SOA token locator so header comments like `; Generated by Victor ... (serial ...)` are never modified instead of the actual `SOA` record serial.
  - Included live DDNS splice + SOA serial bump in Phase 1 read-only diff previews (without freezing live zones) and re-verified/re-confirmed if live frozen zones changed before Phase 2 swap.
  - Moved `swapped_servers` registration before the first file copy so partial swap failures roll back cleanly.
  - Propagated DDNS zone tracking (`BuildManifest.ddns_zones`) across forward and `/24` reverse `.in-addr.arpa` zones so reverse zones are frozen, spliced, thawed, and SOA smoke-tested during deploy.
  - Re-froze already-thawed DDNS zones before rollback file restoration, bumped restored SOA serials above the failed deployed serial, and checked reload/restart exit codes before marking `rolled_back=True`.
  - Skipped backup/swap/restart for unchanged servers unless `--force-reload` is passed.
  - Used unpredictable remote staging paths (`mktemp -d /tmp/victor-stage.XXXXXX`) and rewrote staged paths once per server for non-root local `named-checkconf` / `dhcpd -t` validation.
  - Re-checked remote `mktemp` staging failures loudly without predictable path fallbacks, separated primary key backup directory creation checks from file copies, and scoped reverse `.in-addr.arpa` `ddns_enabled` per subnet CIDR rather than globally.
  - Refused `victor deploy --json` without `--yes` or `--dry-run` so JSON automation cannot hang on interactive confirmation.
- **Discovery, audit, import & inventory accuracy (`src/victor/discovery.py`, `src/victor/importer.py`, `src/victor/inventory.py`, `src/victor/hosts.py`, `src/victor/allocator.py`, `src/victor/audit.py`):**
  - Warned in `victor import` when unmodeled `named.conf` statements (`acl`, `logging`, `controls`, etc.) are skipped during parsing and will not be preserved by wholesale `/etc/named.conf` replacement.
  - Validated `HostEntry.zone` against known configured zones (`main`, `lab`, `extra_zones`, and `inventory.network.zones`), rejected network/broadcast host IPs in `Inventory`, and treated ephemeral `mode="dynamic"` leases without reservation IP pinning (preventing false `ip_conflict` errors in `discover` and allowing `host add --ip` to reclaim dynamic IPs).
  - Prevented `reconcile_discovery` from matching a new MAC onto an existing host by IP alone (emitting `ip_conflict` instead for fixed `static`/`reserved` IPs).
  - Preserved `authoritative` boolean accurately on import, imported `ddns_key_name` / `ddns_key_include`, preserved reverse zone extra records, and normalized preserved record owners to FQDNs so mid-file `$ORIGIN` switches are retained.
  - Made `network.ddns_zones` the single source of truth for DDNS enablement in `build_configs` (warning on `ZoneSettings.ddns_enabled` mismatch), added `victor.yaml` vs `inventory/network.yaml` drift detection and reverse-zone checks in `audit_workspace`, made `save_inventory` atomic per file (`os.replace`), and removed unused `dns_listen_ips` / `_unused_import_guard`.
- **Documentation & CI alignment:**
  - Updated `docs/USER_GUIDE.md`, `docs/SPEC.md`, `docs/DEVOPS_PLAYBOOK.md`, `docs/adr/0003-atomic-ssh-deploy-and-rollback.md`, `pyproject.toml`, `.pre-commit-config.yaml`, and `.github/workflows/ci.yml`.

## [0.1.0] - 2026-11-24

- Initial MVP implementation across Slices 0–7: `doctor`, `init`, `pull`, `audit`, `import`, `room`, `host`, `discover`, `build`, and `deploy`.
