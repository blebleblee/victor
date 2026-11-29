# Victor Troubleshooting Runbook

Operational runbook for diagnosing and recovering from BIND9, ISC DHCP, AdGuard Home, or deployment issues.

---

## 1. BIND9 DDNS Zone Left Frozen (`rndc freeze` / `.jnl` Issues)

**Symptom:** Dynamic DHCP updates stop updating DNS, or `victor pull` / `victor deploy` logs a `CRITICAL: Failed to thaw zone` warning.

**Diagnosis on Primary Server:**
```bash
sudo rndc status
sudo journalctl -u named.service -n 50 --no-pager
```

**Recovery:**
1. Thaw the zone manually:
   ```bash
   sudo rndc thaw home.arpa
   sudo rndc thaw lab.home.arpa
   ```
2. If BIND reports a corrupted `.jnl` journal mismatch after a manual external edit:
   ```bash
   sudo rndc freeze home.arpa
   sudo rm -f /var/lib/named/master/home.arpa.zone.jnl
   sudo named-checkzone home.arpa /var/lib/named/master/home.arpa.zone
   sudo rndc thaw home.arpa
   sudo rndc reload home.arpa
   ```

---

## 2. Secondary DNS Zone Out of Sync (`AXFR` / Serial Drift)

**Symptom:** `victor audit --live` reports `SOA serial drift detected`.

**Diagnosis & Fix:**
1. Confirm `allow-transfer` and `also-notify` on primary include the secondary NUC IP, and `masters` on secondary points to the primary IP.
2. Force a zone retransfer on the secondary NUC:
   ```bash
   sudo rndc retransfer home.arpa
   sudo rndc retransfer lab.home.arpa
   dig @127.0.0.1 home.arpa SOA +short
   ```

---

## 3. AdGuard Home Upstream Forwarding Failures

**Symptom:** Internal LAN names resolve, but external internet domains fail (`SERVFAIL` or timeout during `victor deploy` smoke test).

**Diagnosis:**
1. Verify AdGuard container is running and listening on the configured `adguard_host:adguard_port` (default `127.0.0.1:5353`):
   ```bash
   sudo ss -tulnp | grep 5353
   dig @127.0.0.1 -p 5353 example.com A +short
   ```
2. Run `victor audit` to ensure `named.conf` has `forwarders { 127.0.0.1 port 5353; };` and `forward only;`.

---

## 4. ISC DHCP Failover & SLES 15 Quirks

### Failover Peer Stuck or Config Rejected (`mclt` / `split` on Secondary)
- **Rule:** Only the **primary** `failover peer` block may specify `mclt` and `split` (or `hba`). Including them on the secondary server breaks `dhcpd -t` or failover negotiation. `victor audit` flags this automatically, and `victor build` omits them on secondary.

### `dhcpd` Fails to Start on SLES 15 (`DHCPD_INTERFACE`)
- Check `/etc/sysconfig/dhcpd`:
  ```bash
  grep DHCPD_INTERFACE /etc/sysconfig/dhcpd
  ```
  SLES 15 requires `DHCPD_INTERFACE="eth0"` (or your LAN interface name; `"ANY"` also works in some setups).

### Chrooted Leases Path
- On SLES 15 with `DHCPD_RUN_CHROOTED="yes"`, active leases live at `/var/lib/dhcp/var/lib/dhcp/db/dhcpd.leases`. Victor checks both the standard and chrooted paths during `pull` and `discover`.

---

## 5. Inspecting & Manually Restoring a Deployment Backup

Victor creates a timestamped backup under `/var/backups/victor/<deploy_id>/` on each server it prepares to change. Dry runs, cancelled previews, and unchanged servers skipped by deploy create no backup.

A live deployment holds a lock at `/var/backups/victor/.deploy-lock` on each selected server. If a process or connection died and left the lock behind, check that no deployment or recovery is running before removing the empty lock directory with `sudo rmdir /var/backups/victor/.deploy-lock`.

If automatic rollback fails, use the build manifest and deployment report to identify the affected servers, target paths, and DDNS zones. Rollback leaves a zone file in place if re-freezing its zone fails.

1. Record the current authoritative SOA serial for each affected zone. On the primary, freeze existing DDNS zones with `rndc freeze <zone>` before replacing their files.
2. On each affected server, restore all backed-up target files to their original paths, including the zone configuration include, master zone files, and DHCP sysconfig where present. Preserve ownership and permissions. Use the manifest and backup contents to identify and remove targets created by the failed deployment.
3. Give restored primary zone files an SOA serial newer than the serial served during the failed deployment so secondaries transfer the restored records.
4. Validate with `named-checkconf`, `named-checkzone` for each restored primary zone, and `dhcpd -t -cf <dhcpd.conf>`. After validation, thaw each frozen zone with `rndc thaw <zone>`, reload or restart BIND, and restart DHCP. Use the service names configured for each server.
5. Query each server directly for authoritative SOA answers and confirm secondary serials catch up. Check service status and DHCP logs.

---

## 6. Firewalled or Sleeping Devices Showing `offline`

- `victor discover` transitions unseen `active` hosts to `offline` **without deleting them or releasing their IP**.
- Devices that drop ICMP ping or stay asleep (phones, IoT) may still appear in `dhcpd.leases` or ARP (`ip neigh` `STALE` state).
- To keep all currently active hosts as `active` during an ARP-only discovery pass:
  ```bash
  victor discover --keep-active
  ```

---

## 7. DNSSEC (`dnssec-policy` / `inline-signing`) & Key Recovery

Victor intentionally keeps Git zone files unsigned and excludes `.private`, `.state`, `.jbk`, `.signed`, and `*.key` files from snapshots. Live BIND9 manages signing automatically via `dnssec-policy` and `inline-signing yes;` on the primary server (`AXFR` replicates signed zones to the secondary).

- **Create/refresh an off-Git backup of live signing & TSIG keys:**
  ```bash
  victor backup-keys
  ```
- **Verify key presence and live `DNSKEY` responses:**
  ```bash
  victor audit --live
  ```
- **Restore missing keys from an off-Git backup or deploy backup (`/var/backups/victor/<deploy_id>/keys/`):**
  ```bash
  sudo cp -p /path/to/backup/var/lib/named/K* /var/lib/named/
  sudo chown named:named /var/lib/named/K*
  sudo chmod 600 /var/lib/named/K*.private
  sudo rndc loadkeys <zone>
  sudo rndc sign <zone>
  ```

---

## 8. Delegated Hypervisor & Routed VM Zones (`extra_zones`)

When hosting dedicated subzones for hypervisor VM networks (e.g., `vmhost.lab.example.home` over `192.168.50.0/24`), Victor generates:
- Primary & secondary zone declarations in `/etc/named.d/victor-zones.conf`
- Dedicated `/24` reverse PTR zones (e.g., `50.168.192.in-addr.arpa`)
- Automatic `NS` delegation records in the matching parent zone (`lab.example.home` or `example.home`)

If VMs resolve locally on the hypervisor LAN but fail elsewhere on the network:
1. Confirm the parent zone file contains `vmhost.<parent>. IN NS ns1.<main>.` and `named` reloaded cleanly.
2. Verify `options { allow-query { ... }; allow-recursion { ... }; };` in `named.conf` includes the routed VM subnet (`extra_zones[].subnets`).
3. Confirm your router has the static route to the VM subnet on the hypervisor host.
