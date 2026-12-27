\# Lab 01: Switchport Port Security \& Rogue-Device Mitigation



\- \*\*Date:\*\* December 27, 2026

\- \*\*Environment:\*\* Windows laptop, Cisco Packet Tracer (`SW1` 2960-24TT, `Authorized-PC` on `Fa0/1`, `Server` on `Fa0/2`, `Rogue-laptop`)

\- \*\*SY0-701 Alignment:\*\* Domain 2 — Objectives 2.4 (Unauthorized Physical Access / MAC Flooding Indicators) \& 2.5 (Access Control \& Port Hardening)



\## Summary

Configured Layer 2 switchport port security on `SW1` (`Fa0/1`) with sticky MAC learning and `maximum 1`, triggered an `err-disabled` shutdown using an unauthorized `Rogue-laptop`, recovered the interface manually, and transitioned the violation mode to `restrict`.



\## Controls \& Tests



\### 1. Baseline Topology \& Port Security Configuration

\- \*\*Commands:\*\* `switchport mode access`, `switchport port-security`, `switchport port-security maximum 1`, `switchport port-security mac-address sticky`, `switchport port-security violation shutdown`, unused ports (`Fa0/3-24, Gi0/1-2`) set to `shutdown`

\- \*\*Observation:\*\* `switchport mode access` must be applied first because dynamic ports reject port security (`% Command rejected: ... is a dynamic port`). After pinging `192.168.20.20` from `Authorized-PC`, `SW1` learned sticky MAC `00E0.F90A.550D` with `Port Status: Secure-up` and `Security Violation Count: 0`.

\- \*\*Real-World Mitigation:\*\* Hardens access ports against rogue device plug-ins and MAC flooding attacks while reducing attack surface by shutting down unused switchports.



!\[Baseline Packet Tracer topology with Authorized-PC and Server connected](./screenshots/01-topology-baseline.png)



!\[SW1 port-security verification showing Secure-up and learned sticky MAC](./screenshots/01-port-security-config.png)



\### 2. Rogue-Device Connection \& `shutdown` Violation Test

\- \*\*Commands:\*\* Swapped `Fa0/1` to `Rogue-laptop`, ran `ping 192.168.20.20`, verified via `show port-security` and `show port-security interface FastEthernet0/1`

\- \*\*Observation:\*\* The ping failed with `100% loss`, `Fa0/1` went down (red link lights), and `SW1` reported `Port Status: Secure-shutdown`, `Last Source Address:Vlan: 0060.5C3B.8AEE:1`, and `Security Violation Count: 1`.

\- \*\*Real-World Mitigation:\*\* Immediately isolates unauthorized devices at Layer 2 and generates violation alerts for SOC investigation.



!\[Rogue-laptop ping timing out with 100% packet loss](./screenshots/01-rogue-ping-blocked.png)



!\[Topology showing Fa0/1 shut down after Rogue-laptop connected](./screenshots/01-topology-violation.png)



!\[SW1 port-security status showing Secure-shutdown and Violation Count 1](./screenshots/01-port-security-violation.png)



\### 3. Manual Recovery \& `restrict` Violation Mode

\- \*\*Commands:\*\* `shutdown` → `no shutdown` on `Fa0/1` (after reconnecting `Authorized-PC`), followed by `switchport port-security violation restrict`

\- \*\*Observation:\*\* `Fa0/1` recovered to `Secure-up` with `Violation Mode: Restrict` and `Security Violation Count: 0`. Unlike `shutdown` (disables port + alerts) or `protect` (silent drop, no counter/alert), `restrict` drops unauthorized frames while keeping the port up, incrementing the counter, and sending alerts.

\- \*\*Real-World Mitigation:\*\* Manual recovery forces physical verification before restoring access; in enterprise environments, pair port security with \*\*802.1X NAC\*\* and optionally `errdisable recovery cause psecure-violation` where auto-recovery is appropriate.



!\[SW1 recovery and switch to restrict violation mode](./screenshots/01-port-security-recovery.png)



