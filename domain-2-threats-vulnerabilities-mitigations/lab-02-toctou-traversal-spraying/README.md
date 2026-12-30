cat << 'EOF' > ~/security-plus-sy0-701-labs/domain-2-threats-vulnerabilities-mitigations/lab-02-toctou-traversal-spraying/README.md
# Lab 02: TOCTOU Race Conditions, Path Traversal & Authentication Attacks

| Field | Details |
| :--- | :--- |
| **Domain** | Domain 2 — Threats, Vulnerabilities, and Mitigations (22%) |
| **SY0-701 Objectives** | 2.3 (Race Conditions / TOCTOU), 2.4 (Path Traversal, File Validation, Password Attacks) |
| **Platform** | Kali Linux, Python 3 (standard library only), SQLite 3 |
| **Scope** | Isolated local sandbox — RFC 5737 documentation IPs, synthetic logs, dummy files |
| **Date** | 2026-12-30 |
| **Status** | Complete |

## Overview

This lab moves beyond exam definitions by reproducing three high-impact application and identity flaws inside an isolated Kali Linux sandbox, measuring how naive defenses fail, and verifying engineering-grade fixes. Each module pairs a reproducible vulnerable behavior against its remediated counterpart using only Python's standard library and SQLite—with zero external targets, attack payloads against live systems, or third-party dependencies.

## Skills Demonstrated

- **Application Security & Concurrency:** Reproducing Time-of-Check to Time-of-Use (TOCTOU) race conditions with synchronized threads, then enforcing atomicity with conditional SQL updates and schema-level `UNIQUE` constraints.
- **Secure File Handling:** Demonstrating why single-pass string stripping, late URL decoding, substring extension checks, and naive `startswith()` comparisons fail—then hardening access with canonical path resolution (`is_relative_to()`) and strict allowlisting.
- **Detection Engineering & Credential Hygiene:** Parsing authentication telemetry to separate horizontal password spraying from vertical brute force, correlating follow-on logins, and proving why salted, memory-hard hashing (`scrypt`) breaks precomputed rainbow tables.

## Repository Contents

| File | Purpose |
| :--- | :--- |
| [`toctou_demo.py`](./toctou_demo.py) | Concurrent SQLite simulation comparing check-then-act vs. atomic update and `UNIQUE` constraint |
| [`traversal_demo.py`](./traversal_demo.py) | Local filesystem harness testing vulnerable vs. canonicalized path and extension checks |
| [`auth_sample.log`](./auth_sample.log) | Synthetic authentication logs using RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) |
| [`auth_and_hash_lab.py`](./auth_and_hash_lab.py) | SIEM-style detection parser plus unsalted SHA-256 vs. salted `scrypt` demonstration |
| [`02-toctou-traversal-spraying.md`](./02-toctou-traversal-spraying.md) | Condensed quick-review study summary for SY0-701 exam revision |
| `01-toctou-demo.png` / `02-path-traversal-demo.png` / `03-auth-log-detection.png` | Captured terminal verification evidence |

## Environment & Safety Controls

- All experiments ran locally in an isolated scratch directory (`~/secplus-lab-02`) outside the repository so temporary database files and dummy files never enter version control.
- `secret/dummy_backup.bak` contained placeholder text only (`chmod 600`), and log data used reserved documentation IP ranges (RFC 5737) with synthetic usernames.

---

## Part 1: Race Conditions / TOCTOU (Objective 2.3)

### Concept & Root Cause
A **Time-of-Check to Time-of-Use (TOCTOU)** vulnerability (CWE-367) arises when an application inspects shared state and acts on it in two separate, non-atomic steps. Concurrent threads or parallel requests can slip into that timing gap, both pass the check using stale state, and corrupt balances, bypass limits, or create duplicate records.

| Dimension | TOCTOU / Race Condition | Buffer Overflow |
| :--- | :--- | :--- |
| **Root Cause** | Concurrency/timing gap between state check and update | Writing beyond a fixed-size memory buffer boundary |
| **Target Layer** | Application logic, database rows, or shared files | Process memory (stack or heap) |
| **Typical Impact** | Double-spend, duplicate entries, bypassed limits | Crash (DoS), memory corruption, code execution |
| **Primary Defense** | Atomic conditional updates, row locks, `UNIQUE` constraints | Bounds checking, memory-safe languages, ASLR/DEP |

### Methodology & Observed Results
Using Python's `threading.Barrier(2)` against a local SQLite database initialized with a `$100` balance, [`toctou_demo.py`](./toctou_demo.py) forced two concurrent `$80` withdrawals to read the balance before either wrote back, then tested two remediations:

- **Vulnerable check-then-act:** Both `Thread-2` and `Thread-1` read `$100` and printed `APPROVED (-$80)`, dropping the final balance to **`$-60`**. (Notice `Thread-2` completed first—nondeterministic scheduling is why race flaws often escape single-user testing.)
- **Fixed atomic conditional update:** Combining the check and write inside a single `UPDATE accounts SET balance = balance - ? WHERE id = 1 AND balance >= ?` statement allowed only `Thread-2` (`APPROVED`), returned `INSUFFICIENT_FUNDS` for `Thread-1`, and preserved the final balance at **`$20`**.
- **Fixed duplicate action (`UNIQUE` constraint):** Enforcing `UNIQUE(user_id, post_id)` on the `likes` table allowed `Thread-2` to insert and rejected `Thread-1` with `DUPLICATE_REJECTED`, leaving **`1`** total row.

![TOCTOU vulnerable vs atomic update and UNIQUE constraint verification output](./01-toctou-demo.png)

### Production Remediation
1. **Atomic updates:** Fold state preconditions into the write query itself and verify `rowcount`.
2. **Transactions & locking:** Wrap multi-row transfers in database transactions with pessimistic row locks (`SELECT ... FOR UPDATE`) or optimistic version checks.
3. **Schema constraints & idempotency keys:** Enforce `UNIQUE` database constraints for one-time actions and require client idempotency keys on payment/mutation endpoints.

---

## Part 2: Path Traversal & File-Extension Validation (Objective 2.4)

### Concept & Root Cause
**Path traversal** occurs when untrusted input alters a filesystem path so the server resolves outside its intended base directory (for example, escaping `web_root/public`). Unlike **SQL injection**—which targets a relational database interpreter by blending untrusted data with SQL syntax—traversal targets the OS filesystem boundary.

### Methodology & Observed Results
I built a local directory tree anchored at `BASE_DIR = .../web_root/public`, with a sibling folder (`web_root/public_backup/notes.txt`) and a dummy backup outside the web root (`secret/dummy_backup.bak`). [`traversal_demo.py`](./traversal_demo.py) compared a naive reader (single-pass `replace("../", "")`, URL decoding *after* validation, and substring `.txt` matching) against a hardened reader (rejecting encoded/backslash/null bytes, resolving canonical paths with `Path.resolve()`, checking containment via `is_relative_to()`, and enforcing final-extension plus filename allowlists):

| Test Case | Input | Vulnerable Result | Hardened Result |
| :--- | :--- | :--- | :--- |
| Normal file | `welcome.txt` | `READ OK` (`ext_check=True`) | `ALLOWED` (`welcome.txt`) |
| Nested sequence | `....//....//secret/dummy_backup.bak` | `READ OK` — leaked `DUMMY_BACKUP_FILE_DO_NOT_EXPOSE` (`ext_check=False`) | `BLOCKED` (disallowed final extension: `'.bak'`) |
| URL-encoded path | `%2e%2e%2f%2e%2e%2fsecret%2fdummy_backup.bak` | `READ OK` — leaked `DUMMY_BACKUP_FILE_DO_NOT_EXPOSE` (`ext_check=False`) | `BLOCKED` (encoded/invalid characters rejected) |
| Sibling prefix trap | `../public_backup/notes.txt` | `NOT FOUND` (`ext_check=True`; single-pass strip looked inside `public/public_backup/`) | `BLOCKED` (`escaped base dir; naive startswith=True`) |
| Double extension | `report.txt.php` | `NOT FOUND` (`ext_check=True` falsely passed substring check) | `BLOCKED` (disallowed final extension: `'.php'`) |

Key nuances observed:
- Single-pass removal collapsed `....//` into `../`, and decoding *after* filtering let percent-encoded traversal reach `secret/dummy_backup.bak`.
- Without the buggy strip, `....//` stayed a literal folder name in the hardened reader and was rejected on its final suffix (`.bak`).
- On `../public_backup/notes.txt`, `is_relative_to(BASE_DIR)` properly caught the boundary escape even though a naive string `startswith()` check evaluated to `True`—showing why raw prefix comparisons fail on sibling directories sharing a name prefix.

![Path traversal and extension validation comparison output](./02-path-traversal-demo.png)

### Production Remediation
1. **Eliminate raw user paths where possible:** Map opaque IDs (UUIDs) to server-controlled filenames.
2. **Canonicalize & enforce containment:** Decode/reject invalid encodings before resolution, resolve the canonical absolute path, and validate containment with `is_relative_to()` (or a trailing-separator prefix check).
3. **Strict allowlisting & isolation:** Validate the final parsed suffix and magic bytes against an explicit allowlist, remove execute rights on upload folders, disable directory listing, and keep `.bak`/config files outside the web root with least-privilege permissions.

---

## Part 3: Password Spraying vs. Brute Force vs. Offline Rainbow Tables (Objective 2.4)

### Concept & Detection Model
Online guessing hits live authentication endpoints and leaves SIEM telemetry, whereas **offline cracking** happens off-network after a hash database is stolen:
- **Brute force (vertical):** Many password guesses against **one account** — quickly triggers per-account lockout rules.
- **Password spraying (horizontal):** One common password tried across **many accounts** — evades per-account lockouts unless SIEM rules count *distinct accounts failing per source IP/window*.
- **Offline rainbow tables:** Precomputed hash-to-plaintext lookups run locally against dumped unsalted hashes — generates **zero login-failure alerts** on the target IdP.

### Methodology & Observed Results
[`auth_and_hash_lab.py`](./auth_and_hash_lab.py) parsed [`auth_sample.log`](./auth_sample.log) and compared unsalted SHA-256 against salted `scrypt` for two users sharing the same sample password (`Winter2026!`):

- **Brute force alert:** Flagged `user=j.patel` with `4` failed logins (from `203.0.113.19`, culminating in lockout).
- **Password spraying alert:** Flagged `src_ip=198.51.100.42` failing across `4` distinct accounts (`a.chen`, `k.okafor`, `m.silva`, `s.brooks`), and correlated a subsequent `auth_success` from the same IP for `d.nguyen` (`verify MFA & reset password`).
- **Offline cracking visibility:** Reported `0` alerts in `auth_sample.log`, confirming offline attacks must be detected upstream via credential-store access monitoring and endpoint telemetry.
- **Salted vs. unsalted hashing:**

| User | Unsalted SHA-256 (prefix) | Salted `scrypt` (prefix) | Unique Salt (prefix) |
| :--- | :--- | :--- | :--- |
| `alice` | `204294a2a33e5c0c307d1a4d...` | `1cbde0e621ff6c33ea9a31a6...` | `f03538fa4dab...` |
| `bob` | `204294a2a33e5c0c307d1a4d...` *(identical — rainbow-table exposed)* | `79f49dacb54b800efe0a2080...` *(unique)* | `977073b32df5...` |

![SIEM authentication log detection and salted scrypt comparison output](./03-auth-log-detection.png)

### Layered Defenses

| Control | Primary Threat Mitigated | Role |
| :--- | :--- | :--- |
| **Phishing-resistant MFA (FIDO2/WebAuthn)** | Spraying, brute force, cracked hashes | Strongest backstop when a password is compromised |
| **Banned password lists** | Spraying & dictionary attacks | Blocks seasonal, org-specific, and breached passwords |
| **Smart lockouts & distinct-user SIEM rules** | Brute force & spraying | Throttles single-account floods while detecting horizontal sweeps |
| **Salted, memory-hard hashing (Argon2id, `scrypt`, `bcrypt`)** | Offline rainbow tables & GPU cracking | Unique random salt defeats precomputed tables; memory cost slows cracking |

---

## How to Reproduce Safely

Run inside a temporary directory so generated SQLite/dummy files do not clutter the repository:

```bash
# 1. TOCTOU simulation
mkdir -p /tmp/secplus-lab-02/toctou && cp toctou_demo.py /tmp/secplus-lab-02/toctou/
(cd /tmp/secplus-lab-02/toctou && python3 toctou_demo.py)

# 2. Path traversal simulation
mkdir -p /tmp/secplus-lab-02/traversal/{web_root/public,web_root/public_backup,secret}
cp traversal_demo.py /tmp/secplus-lab-02/traversal/
echo "Welcome to the public page." > /tmp/secplus-lab-02/traversal/web_root/public/welcome.txt
echo "Sibling folder note (not public)." > /tmp/secplus-lab-02/traversal/web_root/public_backup/notes.txt
echo "DUMMY_BACKUP_FILE_DO_NOT_EXPOSE" > /tmp/secplus-lab-02/traversal/secret/dummy_backup.bak
(cd /tmp/secplus-lab-02/traversal && python3 traversal_demo.py)

# 3. Authentication log & hashing simulation
python3 auth_and_hash_lab.py
