# Changelog

All notable changes to Victor are documented in this file.

## [Unreleased]

### Added
- **BIND9 DNSSEC (`dnssec-policy` / `inline-signing`) & off-Git key backup (`src/victor/parsers/bind.py`, `src/victor/inventory.py`, `src/victor/importer.py`, `src/victor/audit.py`, `src/victor/build.py`, `src/victor/pull.py`, `src/victor/deploy.py`, `src/victor/cli.py`):**
  - Parsed top-level `dnssec-policy` blocks and per-zone `dnssec-policy`, `key-directory`, and `inline-signing` directives; imported and rendered them cleanly in `named.conf.j2` and `named_zones.conf.j2` so BIND9 signs unsigned zones automatically while Victor keeps only unsigned zone files in Git.
  - Added offline/live DNSSEC audit checks (referenced policy definition, `inline-signing yes;` on DDNS zones, legacy inline `DNSKEY` detection, on-host `K*.private` presence, and live `dig DNSKEY`).
  - Added `victor backup-keys` (`backup_dnssec_keys`, `chmod 0700`/`0600` outside Git with workspace warning) and automatic primary key archival into `{backup_dir}/keys/` during `victor deploy`.
- **Separate hypervisor/lab zones & routed subnets (`src/victor/config.py`, `src/victor/inventory.py`, `src/victor/hosts.py`, `src/victor/importer.py`, `src/victor/audit.py`, `src/victor/build.py`, `src/victor/deploy.py`):**
  - Added `network.extra_zones` (`HypervisorZoneConfig`: `domain`, `subnets`, `ddns_enabled`, `delegated_from`) and relaxed `HostEntry.zone` beyond `main`/`lab` so dedicated zones such as `lab.example.home` and `vmhost.lab.example.home` (with routed VM subnets like `192.168.50.0/24`) are imported, audited, validated for host allocation, assigned multi-zone `/24` reverse PTR zones, given automatic deduplicated parent `NS` delegations, and smoke-tested on deploy.

### Security & Safety
- **Privileged SSH/SFTP hardening (`src/victor/transport.py`, `src/victor/config.py`):**
  - Wrapped compound shell commands (`&&`, `||`, `;`, `|`, `>`, `<`, `*`, `$`) in `sudo -n sh -c '...'` so backup, swap, and key-staging commands run privileged end-to-end.
  - Added `sudo -n` fallbacks (`sh -c 'test -e/-d ... && echo Y || echo N'`, `base64`, `find`) for SFTP `file_exists`, `is_dir`, `read_bytes`, and `list_files_recursive` when reading root-only files such as `/etc/named.conf`; restricted `file_exists`/`is_dir`/`list_files_recursive` to treat only `ENOENT`/`FileNotFoundError` as missing (raising sudo refusals, `sudo find` failures, timeouts, and I/O errors so deploy aborts before backup).
  - Drained `stdout` and `stderr` concurrently in `ParamikoTransport.run`, enforced `command_timeout` on channel exit-status waits (`U5`), and automatically invalidated/reopened poisoned or timed-out SFTP sessions on the next file operation (`U4`).
  - Enabled fast SLES builder image reuse in `packaging/build-sles-bundle.sh` and `.github/workflows/release.yml` (`vars.SLES_BUILDER_IMAGE`), and expanded Docker integration coverage for `dnssec-policy` + `extra_zones`.
  - Hardened `_rollback_server`, `deploy_workspace` cleanup, and `pull` thaw cleanup to catch `(OSError, paramiko.SSHException)` per remote call so a timeout on one zone or server never aborts rolling back secondary servers, thawing remaining zones, or closing transports (keeping `rolled_back=True` if a skipped SOA serial bump still falls back cleanly to `cp -p`).
  - Guarded `pull`'s per-file `file_exists` checks and per-server pull execution against `(OSError, paramiko.SSHException)` so one failing path or server records warnings/`error` without aborting remaining servers or leaving an unmanifested snapshot folder; added `--allow-partial` so incomplete multi-server pulls exit non-zero and do not advance `LATEST` unless explicitly requested.
- **Validation, CI & SLES 15 RPM Packaging (`src/victor/build.py`, `src/victor/deploy.py`, `packaging/`, `.github/workflows/`):**
  - Switched Docker validation (`named-checkconf`, `named-checkzone`, `dhcpd -t`) from `-v` host bind mounts to in-memory tar streaming over `docker run -i --entrypoint sh` (`tar -xf -`, passing `stdin_bytes` uniformly through `LocalCommandRunner`), ensured `<named_data_dir>/{master,slave}` directories are created/included in both Docker/local validation stages and `_run_remote_validation` (fixing secondary `named-checkconf -t`), and isolated unit tests from host binaries via `tests/unit/conftest.py`.
  - Added self-contained SLES 15.6 bundle & RPM packaging (`packaging/victor.spec` with `BuildArch: x86_64`, `%license`, and `%global __os_install_post %{nil}`, pinned `uv` + SHA-256 verification, `zypper` exit `106` / `container-suseconnect` handling, and isolated `python -I` + `site.addsitedir` launcher in `packaging/build-sles-bundle.sh`, `packaging/victor.sudoers`) and consolidated `.github/workflows/release.yml` into a single `release` job (no v4 artifact transfer required on Gitea) gated on `docker-integration` before publishing to Gitea Releases + Gitea's RPM package registry (`enable-cache: false` across CI/release).
  - Restricted `servers.<name>` (and stale manifest pruning) to safe directory identifiers (`^[A-Za-z0-9_-]+$`), and added `command_timeout` and `strict_host_key_checking` to `victor init` example configs.
  - Defaulted `ParamikoTransport` to `RejectPolicy` against system and `~/.ssh/known_hosts` (`strict_host_key_checking: true`), and added `~/.ssh/config` `ProxyCommand` support.
- **Secret scrubbing (`src/victor/pull.py`, `src/victor/cli.py`, `src/victor/config.py`, `src/victor/importer.py`):**
  - Excluded `*tsig*`, `rndc.key`, `dhcpd.key`, `ddns.key`, `.key`, `.pem`, and BIND DNSSEC private/signed artifacts (`.private`, `.state`, `.jbk`, `.signed`) from pulled snapshots; followed `dhcpd.conf` `include` directives (and optional `ServerPaths.dhcpd_include`), and redacted both quoted and unquoted inline `secret ...;` values everywhere (including inside `#` comments, multiple keys per line, and included DHCP files) to `<REDACTED_BY_VICTOR>`.
  - Fixed `victor import` to recognize canonicalized FQDN zone owners (`host.domain.`) for static `A` hosts and `CNAME` aliases alongside unqualified relative owners.
  - Updated `victor init` to generate a workspace `.gitignore` excluding key material, `.env*`, `victor.local.yaml`, and `generated/`.

### Fixed
- **Transactional build & deploy correctness (`src/victor/build.py`, `src/victor/deploy.py`):**
  - Staged `build_configs` output in a temporary directory and promoted only per-server subdirectories and `build-manifest.json` into `target_dir` after all validations pass (preserving unrelated files when `--output .` is used, while pruning stale server folders removed from `victor.yaml`).
  - Recorded `validation_passed` accurately (`False` when `--no-validate` is used) and enforced `build-manifest.json` presence, `validation_passed=True` (unless `--allow-unvalidated`), and per-file SHA-256 verification before deployment.
  - Fixed `_bump_zone_soa_serial` using a comment-aware SOA token locator so header comments like `; Generated by Victor ... (serial ...)` are never modified instead of the actual `SOA` record serial.
  - Included live DDNS splice + SOA serial bump in Phase 1 read-only diff previews (without freezing live zones) and re-verified/re-confirmed if live frozen zones changed before Phase 2 swap.
  - Moved `swapped_servers` registration before the first file copy so partial swap failures roll back cleanly.
  - Propagated DDNS zone tracking (`BuildManifest.ddns_zones`) across forward and `/24` reverse `.in-addr.arpa` zones so reverse zones are frozen, spliced, thawed, and SOA smoke-tested during deploy.
  - Re-froze already-thawed DDNS zones before rollback file restoration, bumped restored SOA serials above the failed deployed serial, and checked reload/restart exit codes before marking `rolled_back=True`.
  - Skipped backup/swap/restart for unchanged servers unless `--force-reload` is passed.
  - Used unpredictable remote staging paths (`mktemp -d /tmp/victor-stage.XXXXXX`) and rewrote staged paths once per server for non-root local `named-checkconf` / `dhcpd -t` validation.
- **Discovery, audit, import & inventory accuracy (`src/victor/discovery.py`, `src/victor/importer.py`, `src/victor/inventory.py`, `src/victor/audit.py`):**
  - Prevented `reconcile_discovery` from matching a new MAC onto an existing host by IP alone (emitting `ip_conflict` instead).
  - Preserved `authoritative` boolean accurately on import, imported `ddns_key_name` / `ddns_key_include`, preserved reverse zone extra records, and normalized preserved record owners to FQDNs so mid-file `$ORIGIN` switches are retained.
  - Made `network.ddns_zones` the single source of truth for DDNS enablement in `build_configs` (warning on `ZoneSettings.ddns_enabled` mismatch), added `victor.yaml` vs `inventory/network.yaml` drift detection and reverse-zone checks in `audit_workspace`, made `save_inventory` atomic per file (`os.replace`), and removed unused `dns_listen_ips` / `_unused_import_guard`.
- **Documentation & CI alignment:**
  - Updated `docs/USER_GUIDE.md`, `docs/SPEC.md`, `docs/DEVOPS_PLAYBOOK.md`, `docs/adr/0003-atomic-ssh-deploy-and-rollback.md`, `pyproject.toml`, `.pre-commit-config.yaml`, and `.github/workflows/ci.yml`.

## [0.1.0] - 2026-11-24

- Initial MVP implementation across Slices 0–7: `doctor`, `init`, `pull`, `audit`, `import`, `room`, `host`, `discover`, `build`, and `deploy`.
