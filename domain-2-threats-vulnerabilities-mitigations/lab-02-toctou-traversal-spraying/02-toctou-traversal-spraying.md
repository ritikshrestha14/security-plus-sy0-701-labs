# Domain 2 Lab 02: TOCTOU, Path Traversal & Authentication Attacks

- **Date:** 2026-12-30
- **Environment:** Kali Linux local Python 3 / SQLite sandbox (RFC 5737 documentation IPs, synthetic logs)
- **SY0-701 Alignment:** Domain 2 — Objectives 2.3 (Race Conditions / TOCTOU) & 2.4 (Path Traversal, File Validation, Password Attacks)

## Summary

This lab demonstrates three common Domain 2 vulnerability classes in an isolated Kali Linux sandbox using safe, local Python simulations: concurrent check-then-act race conditions, naive filesystem path and extension validation flaws, and authentication log patterns separating brute force, password spraying, and offline hash cracking. Each vulnerable behavior is paired with verified server-side mitigations including atomic database updates, canonical path containment, allowlisting, SIEM correlation rules, and salted `scrypt` hashing.

## Findings

### Finding 1: Race Conditions / TOCTOU (Objective 2.3)

- **Concept:** A Time-of-Check to Time-of-Use (TOCTOU) flaw occurs when concurrent operations inspect shared state and act on it in separate steps, allowing both requests to pass the check before state updates. Unlike a buffer overflow (writing past a fixed memory buffer on the stack or heap), TOCTOU exploits timing and concurrency in application or database logic.
- **Defensive Observation:** With a `$100` SQLite starting balance and two concurrent `$80` withdrawals, both `Thread-2` and `Thread-1` read `$100` and succeeded, dropping the balance to `$-60`. Applying an atomic conditional `UPDATE ... WHERE id = 1 AND balance >= ?` allowed only one withdrawal (`$20` final balance), and `UNIQUE(user_id, post_id)` rejected the duplicate like insert so only `1` row remained.
- **Remediation:** Replace separate read-then-write logic with single atomic conditional updates, database transactions with row locks (`SELECT ... FOR UPDATE`), and schema-level `UNIQUE` constraints or idempotency keys.

![TOCTOU vulnerable vs atomic update and UNIQUE constraint output](./01-toctou-demo.png)

### Finding 2: Path Traversal & File-Extension Validation (Objective 2.4)

- **Concept:** Path traversal happens when untrusted input escapes an intended base directory on the OS filesystem (versus SQL injection, which alters queries inside a database interpreter). Single-pass string stripping, late URL decoding, and substring extension checks fail to block nested sequences, encoded paths, sibling-folder prefix matches, or double extensions.
- **Defensive Observation:** The vulnerable reader leaked `DUMMY_BACKUP_FILE_DO_NOT_EXPOSE` from `secret/dummy_backup.bak` on both `....//....//secret/dummy_backup.bak` and URL-encoded `%2e%2e%2f%2e%2e%2fsecret%2fdummy_backup.bak`, and returned `ext_check=True` on `report.txt.php`. The hardened reader permitted only `welcome.txt`, blocked encoded input, rejected `../public_backup/notes.txt` via `is_relative_to()` even though naive `startswith()` returned `True`, and blocked `.bak` and `.php` final suffixes.
- **Remediation:** Reject encoded traversal characters early, resolve canonical paths (`resolve()` + `is_relative_to()`), enforce strict filename/extension allowlists on the final suffix (plus content validation), and store backups outside the web root with least-privilege permissions.

![Path traversal and extension validation comparison output](./02-path-traversal-demo.png)

### Finding 3: Password Spraying vs. Brute Force vs. Offline Rainbow Tables (Objective 2.4)

- **Concept:** Brute force concentrates many guesses on one account (triggering per-user lockouts), whereas password spraying spreads one guess across many accounts from the same source IP to evade lockouts. Offline rainbow-table attacks crack stolen password hashes entirely off-network, generating zero login-failure alerts in authentication logs.
- **Defensive Observation:** Parsing `auth_sample.log` flagged `user=j.patel` for brute force (`4` failed logins) and `src_ip=198.51.100.42` for password spraying across `4` distinct accounts (`a.chen`, `k.okafor`, `m.silva`, `s.brooks`), correlating a subsequent login as `d.nguyen` from the same IP; offline cracking alerts remained `0`. Unsalted SHA-256 produced identical hashes for `alice` and `bob` (`204294a2a33e5c0c307d1a4d...`), while per-user salted `scrypt` produced unique outputs.
- **Remediation:** Enforce phishing-resistant MFA, block common/breached passwords via banned lists, pair account lockouts with distinct-user-per-IP SIEM alerting, and store passwords using salted, memory-hard hashing (Argon2id, `scrypt`, or `bcrypt`) while protecting credential stores.

![SIEM authentication log detection and salted scrypt comparison](./03-auth-log-detection.png)
