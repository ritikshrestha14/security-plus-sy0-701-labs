# Lab 03: Local Host-Integrity Audit (chkrootkit & rkhunter)

| Field | Details |
| :--- | :--- |
| **Domain** | Domain 2 — Threats, Vulnerabilities, and Mitigations (22%) |
| **SY0-701 Objectives** | 2.4 (Rootkits, Log Tampering & Indicators), 2.5 (Hardening, FIM & Secure Boot) |
| **Platform** | Kali Linux on Dell Latitude 5300 (`chkrootkit` 0.59, `rkhunter` 1.4.6) |
| **Scope** | Local, non-destructive read-only host-integrity audit (no malware samples or external scans) |
| **Date** | 2026-12-31 |
| **Status** | Complete |

## Overview

This lab executes a purely defensive host-integrity audit on a local Kali Linux laptop by pairing two complementary userland scanners: `chkrootkit` (signature, process, log, and raw-socket checks) and `rkhunter` (file-property baseline hashing, permissions, hidden files, kernel checks, and SSH hygiene). Every flagged warning is systematically triaged to separate benign Debian/Kali package artifacts from real compromise indicators—connecting hands-on alert triage directly to enterprise FIM, EDR telemetry, Secure Boot, and offline incident-response principles.

## Skills Demonstrated

- **Host-Integrity Auditing:** Combining signature-based (`chkrootkit`) and baseline-based (`rkhunter --propupd`) scanners to inspect binaries, hidden dotfiles, raw-socket listeners, shared memory, and system configuration posture.
- **False-Positive Triage:** Distinguishing legitimate Debian-packaged dotfiles, desktop shared-memory allocations, and Wi-Fi daemons from genuine rootkit indicators using package attribution and log line context.
- **Defensive Architecture Thinking:** Documenting why userland tools cannot prove a compromised kernel is clean and mapping local audit gaps to off-host FIM, centralized logging, Secure Boot, offline live-boot forensics, and clean reimaging.

## Repository Contents

| File | Purpose |
| :--- | :--- |
| [`03-chkrootkit-audit.png`](./03-chkrootkit-audit.png) | `chkrootkit` 0.59 version, test list, 16 Debian-packaged dotfiles, and `ifpromisc` Wi-Fi warnings |
| [`03-rkhunter-scan.png`](./03-rkhunter-scan.png) | `/etc/rkhunter.conf` defaults, `--propupd` (142 files), `--check --rwo --sk` warnings, and `System checks summary` |
| [`03-rkhunter-warnings-detail.png`](./03-rkhunter-warnings-detail.png) | Line-numbered `/var/log/rkhunter.log` warning context including skipped missing-log check |

---

## Part 1: `chkrootkit` Host & Sniffer Audit (Objective 2.4)

### Methodology
Checked the installed version and test modules (`chkrootkit -V`), then ran quiet mode (`sudo chkrootkit -q`) to hide clean `not found` / `not infected` lines and surface only suspicious entries for triage.

### Observed Results
- **Version:** `chkrootkit` 0.59.
- **Hidden files/directories (16 findings, 13 Debian packages):** Every flagged dotfile (`.gitkeep`, `.gitignore`, `.rels`, `.f2py_f2cmap`, `.lock`, `.jinfo`, `.coveragerc`, `.document`, `.notice`, `.prettierignore`) resolved cleanly to an installed package: `hashcat` (2), `gophish` (1), `python3-lsassy` (1), `python3-docx` (1), `python3-numpy` (2), `python3-setuptools` (1), `theharvester` (1), `openjdk-21-jre-headless:amd64` (1), `openjdk-25-jre-headless:amd64` (1), `llvm-18-tools` (1), `ruby-rubygems` (2), `firmware-atheros` (1), and `caido` (1).
- **`ifpromisc` raw-socket warnings:** Flagged `wlan0: PACKET SNIFFER(/usr/sbin/NetworkManager[734], /usr/sbin/wpa_supplicant[832])` and `Unknown interface(s): PACKET SNIFFER(/usr/sbin/wpa_supplicant[832])`.

### Triage Verdict
All findings align with expected Kali/Debian package contents and standard Wi-Fi management daemons holding raw sockets on `wlan0`. In a production incident, analysts confirm unknown raw-socket processes are not executing from `/tmp`, `/dev/shm`, or deleted binary paths.

![chkrootkit 0.59 quiet audit output](./03-chkrootkit-audit.png)

---

## Part 2: `rkhunter` Baseline, Scan & Summary (Objectives 2.4 & 2.5)

### Methodology
Attempted signature verification (`sudo rkhunter --update`), inspected update directives in `/etc/rkhunter.conf`, captured the local file-properties baseline (`sudo rkhunter --propupd`), executed a warnings-only non-interactive scan (`sudo rkhunter --check --rwo --sk`), and extracted the final summary block from `/var/log/rkhunter.log`.

### Observed Results
- **Update configuration:** `programs_bad.dat`, `backdoorports.dat`, `suspscan.dat`, and `i18n versions` returned `[ Update failed ]` (`mirrors.dat` skipped) because Kali/Debian ships with `UPDATE_MIRRORS=0`, `MIRRORS_MODE=1`, and `WEB_CMD=/bin/false`, delegating database updates to `apt`.
- **Baseline (`--propupd`):** `Rootkit Hunter version 1.4.6` indexed **142** of 181 searched files into the local baseline database.
- **Scan summary (end date `Thu Dec 31 01:07:41 AM PST 2026`, runtime `1 minute and 33 seconds`):**
  - `Files checked`: **142** (`Suspect files`: **1**)
  - `Rootkits checked`: **500** (`Possible rootkits`: **2**)
  - `Applications checks`: **All checks skipped** (package default)

![rkhunter configuration defaults, propupd baseline, warnings, and summary](./03-rkhunter-scan.png)

---

## Part 3: Warning-by-Warning Triage (Log Line Context)

Extracted exact warning lines from `/var/log/rkhunter.log` with `sudo grep -n -C 1 "Warning:" /var/log/rkhunter.log`:

| Log Line | Finding | Triage Assessment | Action / Hardening Note |
| :--- | :--- | :--- | :--- |
| `337–338` | `/usr/bin/lwp-request` flagged as Perl script text executable (`Suspect files: 1`) | Likely benign Kali/Debian package script (`libwww-perl`) | Verify package ownership and hash integrity with `dpkg -S` / `dpkg -V` |
| `1759–1761` | `/usr/bin/xfdesktop` (PID `1712`, owner `kali`) shared memory segments: `2.0MB` and `64MB` (allowed limit: `1.0MB`) | Benign desktop environment allocation exceeding default threshold | Whitelist only known desktop processes if tuning noise in policy |
| `1850–1852` | SSH `PermitRootLogin` not set (default warning) | Configuration hardening reminder | Explicitly set `PermitRootLogin no` in `/etc/ssh/sshd_config` if SSH is enabled |
| `1865–1867` | `/dev/shm/sem.haveged_sem: data` | Benign POSIX semaphore created by `haveged` entropy daemon | Monitor `/dev/shm` for unexpected executables rather than daemon semaphores |
| `1868–1870` | Hidden directory `/etc/.java` and file `/etc/.updated` (ASCII text) | Benign Java config folder and `systemd` package-update marker | Re-check only if unexpected scripts, binaries, or modified timestamps appear |
| `1871` | `Checking for missing log files` `[ Skipped ]` | Check disabled in default scan configuration | Forward auth/kernel logs off-host to prevent unnoticed local log deletion |

*Note on additional checks:* `mokutil` was not installed on this system during the initial check, and `chklastlog` produced no deletion warnings when invoked without path flags.

![Line-numbered rkhunter log warning details](./03-rkhunter-warnings-detail.png)

---

## SY0-701 Alignment & Defense-in-Depth

### Why Neither Tool Alone Proves a Host Is Clean
Both `chkrootkit` and `rkhunter` run in **userland** and rely on OS system calls to read files, `/proc`, and logs. A **Ring 0 kernel rootkit** (or **bootkit** below the kernel) can hook syscalls such as `getdents64` or `read` to hide rogue binaries, modules, and PIDs directly from the scanners. Likewise, running `--propupd` on an already compromised machine permanently records tampered binaries as the trusted baseline.

### Mapped Domain 2.5 Controls & SOC/DFIR Practice
| Control | Threat Mitigated | Real-World Role |
| :--- | :--- | :--- |
| **Secure Boot & signed bootloaders (TPM 2.0)** | Bootkits & unsigned kernel modules | Enforces cryptographic trust before the OS kernel executes |
| **Off-host FIM (e.g., Wazuh / OSSEC / AIDE)** | Tampered binaries, SUID changes, `/etc/ld.so.preload` | Stores trusted hashes remotely so local attackers cannot alter baselines |
| **Centralized log forwarding & EDR** | Local `wtmp`/`lastlog` scrubbing & hidden processes | Ships auth, process, and module-load events off-host in real time |
| **Offline / live-boot forensics** | Syscall-hooking kernel rootkits | Inspects disk contents from a trusted, read-only external boot image |
| **Rebuild from trusted golden image** | Confirmed rootkit/bootkit compromise | Eliminates residual persistence instead of trusting in-place cleanup |

---

## How to Reproduce Safely

```bash
# 1. Install and run chkrootkit quiet audit
sudo apt update && sudo apt install -y chkrootkit rkhunter
chkrootkit -V && sudo chkrootkit -q

# 2. Check rkhunter defaults, build local baseline (clean host only), and scan
sudo grep -E '^(UPDATE_MIRRORS|MIRRORS_MODE|WEB_CMD)=' /etc/rkhunter.conf
sudo rkhunter --propupd
sudo rkhunter --check --rwo --sk

# 3. Review exact log line context and summary
sudo grep -n -C 1 "Warning:" /var/log/rkhunter.log
sudo grep -A 25 "System checks summary" /var/log/rkhunter.log
```

---

[Back to repository index](../../README.md)
