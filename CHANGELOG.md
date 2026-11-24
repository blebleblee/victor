# Changelog

All notable changes to Victor are documented in this file.

## [Unreleased]

### Security & Safety
- **Privileged SSH/SFTP hardening (`src/victor/transport.py`, `src/victor/config.py`):**
  - Wrapped compound shell commands (`&&`, `||`, `;`, `|`, `>`, `<`, `*`, `$`) in `sudo -n sh -c '...'` so backup, swap, and key-staging commands run privileged end-to-end.
  - Added `sudo -n` fallbacks (`test`, `base64`, `find`) for SFTP `file_exists`, `is_dir`, `read_bytes`, and `list_files_recursive` when reading root-only files such as `/etc/named.conf`.
  - Defaulted `ParamikoTransport` to `RejectPolicy` against system and `~/.ssh/known_hosts` (`strict_host_key_checking: true`), and added `~/.ssh/config` `ProxyCommand` support.
- **Secret scrubbing (`src/victor/pull.py`, `src/victor/cli.py`):**
  - Excluded `*tsig*`, `rndc.key`, `dhcpd.key`, `ddns.key`, `.key`, and `.pem` files from pulled snapshots and redacted inline `secret "...";` values to `<REDACTED_BY_VICTOR>`.
  - Updated `victor init` to generate a workspace `.gitignore` excluding key material, `.env*`, `victor.local.yaml`, and `generated/`.

### Fixed
- **Transactional build & deploy correctness (`src/victor/build.py`, `src/victor/deploy.py`):**
  - Staged `build_configs` output in a temporary directory and promoted to `generated/` only after all validations pass.
  - Enforced `build-manifest.json` presence, `validation_passed=True`, and per-file SHA-256 verification before deployment.
  - Moved `swapped_servers` registration before the first file copy so partial swap failures roll back cleanly.
  - Propagated DDNS zone tracking (`BuildManifest.ddns_zones`) across forward and `/24` reverse `.in-addr.arpa` zones so reverse zones are frozen, spliced, thawed, and SOA smoke-tested during deploy.
  - Re-froze already-thawed DDNS zones before rollback file restoration, bumped restored SOA serials above the failed deployed serial, and checked reload/restart exit codes before marking `rolled_back=True`.
  - Stopped freezing DDNS zones during `--dry-run` and diff confirmation; skipped backup/swap/restart for unchanged servers unless `--force-reload` is passed.
  - Used unpredictable remote staging paths (`mktemp -d /tmp/victor-stage.XXXXXX`) and rewrote staged paths for non-root local `named-checkconf` / `dhcpd -t` validation.
- **Discovery, import & inventory accuracy (`src/victor/discovery.py`, `src/victor/importer.py`, `src/victor/inventory.py`, `src/victor/audit.py`):**
  - Prevented `reconcile_discovery` from matching a new MAC onto an existing host by IP alone (emitting `ip_conflict` instead).
  - Preserved `authoritative` boolean accurately on import, imported `ddns_key_name` / `ddns_key_include`, preserved reverse zone extra records, and normalized preserved record owners to FQDNs so mid-file `$ORIGIN` switches are retained.
  - Respected `ZoneSettings.ddns_enabled` in `build_configs`, added `victor.yaml` vs `inventory/network.yaml` drift detection in `audit_workspace`, made `save_inventory` atomic per file (`os.replace`), and removed unused `dns_listen_ips` / `_unused_import_guard`.
- **Documentation & CI alignment:**
  - Updated `docs/USER_GUIDE.md`, `docs/SPEC.md`, `docs/DEVOPS_PLAYBOOK.md`, `docs/adr/0003-atomic-ssh-deploy-and-rollback.md`, `pyproject.toml`, `.pre-commit-config.yaml`, and `.github/workflows/ci.yml` to match actual implementation behavior and locked tool versions.

## [0.1.0] - 2026-11-24

- Initial MVP implementation across Slices 0–7: `doctor`, `init`, `pull`, `audit`, `import`, `room`, `host`, `discover`, `build`, and `deploy`.
