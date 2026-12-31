# CompTIA Security+ (SY0-701) Hands-On Labs

Practical lab builds, sanitized configurations, and verification evidence documenting preparation for the **CompTIA Security+ (SY0-701)** exam.

## Domain 4 — Security Operations (28%)

| Lab | SY0-701 Objectives | Platform | Key Topics | Status |
| :--- | :--- | :--- | :--- | :--- |
| [Lab 01: AAA, RADIUS, SSH & Syslog/NTP](./domain-4-security-operations/lab-01-aaa-radius-ssh-syslog-ntp/01-aaa-radius-ssh-syslog-ntp.md) | 4.1, 4.4, 4.6 | Cisco Packet Tracer | Centralized AAA, SSH vs. Telnet, NTP, Syslog, port hardening | Complete |
| [Lab 02: IEEE 802.1X Port-Based NAC](./domain-4-security-operations/lab-02-8021x-port-based-nac/02-8021x-port-based-nac.md) | 4.5, 4.6 | Cisco Packet Tracer | Supplicant/Authenticator/RADIUS flow, port-control states | Complete |
| [Lab 03: Local Nmap Scan & Cookie Flag Review](./domain-4-security-operations/lab-03-kali-recon-cookie-flags/README.md) | 4.1, 4.3 | Kali Linux + Docker | Vulnerability reconnaissance, `Secure` & `HttpOnly` cookie flags | Complete |

## Domain 2 — Threats, Vulnerabilities, and Mitigations (22%)

| Lab | SY0-701 Objectives | Platform | Key Topics | Status |
| :--- | :--- | :--- | :--- | :--- |
| [Lab 01: Switchport Port Security & Rogue-Device Mitigation](./domain-2-threats-vulnerabilities-mitigations/lab-01-port-security/01-port-security.md) | 2.4, 2.5 | Cisco Packet Tracer | Sticky MAC, `maximum 1`, `shutdown`/`restrict` violation modes, rogue-device blocking | Complete |
| [Lab 02: TOCTOU, Path Traversal & Password Attacks](./domain-2-threats-vulnerabilities-mitigations/lab-02-toctou-traversal-spraying/README.md) | 2.3, 2.4 | Kali Linux (Python 3 + SQLite) | Race conditions, atomic updates, canonical paths, spraying vs. brute force, salted `scrypt` | Complete |
| [Lab 03: Local Host-Integrity Audit (chkrootkit & rkhunter)](./domain-2-threats-vulnerabilities-mitigations/lab-03-rootkit-detection/README.md) | 2.4, 2.5 | Kali Linux (Dell Latitude 5300) | Rootkits, `chkrootkit`, `rkhunter`, false-positive triage, FIM baselines, SSH hardening | Complete |



## Repository Hygiene
- All passwords, secrets, and community strings are lab-only placeholders.
- Companion AppSec notes live in [appsec-bug-bounty-journal](https://github.com/ritikshrestha14/appsec-bug-bounty-journal).
