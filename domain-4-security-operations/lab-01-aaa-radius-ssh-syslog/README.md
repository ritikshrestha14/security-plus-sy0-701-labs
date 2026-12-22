\# Lab 01: AAA, RADIUS, SSH Hardening, NTP \& Centralized Syslog



\*\*CompTIA Security+ (SY0-701) Objectives:\*\* 4.1 (Security Baselines \& Hardening), 4.4 (Alerting \& Monitoring), 4.6 (Identity \& Access Management)  

\*\*Platform:\*\* Cisco Packet Tracer (`2911`, `2960-24TT`, `Server-PT`, `PC-PT`)



\## Topology \& IP Plan



| Device | Model | Interface | IP Address | Subnet Mask | Role |

| :--- | :--- | :--- | :--- | :--- | :--- |

| R1 | 2911 | GigabitEthernet0/0 | 192.168.10.1 | 255.255.255.0 | Gateway, SSH v2 target, AAA client |

| SW1 | 2960-24TT | Vlan1 | 192.168.10.2 | 255.255.255.0 | Unused-port hardening, Syslog source |

| SRV1 | Server-PT | FastEthernet0 | 192.168.10.10 | 255.255.255.0 | RADIUS, NTP \& Syslog server |

| ADMIN-PC | PC-PT | FastEthernet0 | 192.168.10.20 | 255.255.255.0 | Admin workstation (SSH/Telnet testing) |



\## Key Controls Implemented



\- \*\*Encrypted Remote Admin (Obj. 4.1):\*\* Replaced Telnet with SSH v2.0 using a 2048-bit RSA key (`crypto key generate rsa`, `ip ssh version 2`, and `transport input ssh` on `line vty 0 4`).

\- \*\*Centralized AAA with Local Fallback (Obj. 4.6):\*\* Enabled `aaa new-model`, pointed RADIUS authentication to `192.168.10.10` port `1812` via `aaa authentication login default group radius local`, enabled `aaa accounting exec default start-stop group radius`, and maintained a local `backupadmin` fallback account.

\- \*\*Unused Port Hardening (Obj. 4.1):\*\* Shut down and labeled unused switch ports `FastEthernet0/5 - 24` (`UNUSED-HARDENED`).

\- \*\*Centralized Logging \& Time Sync (Obj. 4.4):\*\* Configured `ntp server 192.168.10.10`, `service timestamps log datetime msec`, and `logging 192.168.10.10` (Syslog UDP port `514`).



\## Verification Results



\- \*\*SSH v2.0 Enforcement:\*\* `show ip ssh` confirmed `SSH Enabled - version 2.0` (`Authentication timeout: 120 secs; Authentication retries: 3`).

\- \*\*RADIUS SSH Access vs. Telnet Block:\*\* `ssh -l adminlab 192.168.10.1` authenticated via `SRV1` and opened `R1>`, while `telnet 192.168.10.1` closed with `\[Connection to 192.168.10.1 closed by foreign host]`.

\- \*\*NTP-Synchronized Syslog:\*\* `SRV1` captured `%SYS-5-CONFIG\_I` and `%SYS-6-LOGGINGHOST\_STARTSTOP` messages from `192.168.10.2`, transitioning from unsynced `03.01.1993` timestamps to `12.23.2026` once NTP synced.



\## Packet Tracer Notes



\- Regenerated the RSA key from the default `512` bits to `2048` bits because SSH v2 requires at least `768` bits (and verified with `show ip ssh` after the console initially printed `SSH 1.99`).

\- Omitted inline `acct-port 1813` on `radius-server host` and `logging trap informational` due to Packet Tracer IOS syntax limits; default severity-6 informational logs still forwarded normally.

\- On `ADMIN-PC`, `Trying 192.168.10.1 ...Open` briefly appears before `closed by foreign host` when Telnet is blocked by `transport input ssh`.



\## Verification Evidence



\### Topology

!\[Topology](./screenshots/01-topology.png)



\### SSH Allowed / Telnet Refused

!\[SSH vs Telnet](./screenshots/02-ssh-vs-telnet.png)



\### NTP-Synced Syslog Events

!\[Syslog \& NTP](./screenshots/03-syslog-ntp.png)



\## Lab Artifacts \& Hygiene



\- Config exports \& topology: \[show-run-r1.txt](./show-run-r1.txt) · \[show-run-sw1.txt](./show-run-sw1.txt) · \[lab-01-aaa-ssh-syslog.pkt](./lab-01-aaa-ssh-syslog.pkt)

\- All accounts (`adminlab`, `backupadmin`) and shared keys (`labradius123`) are disposable lab-only placeholders used inside an isolated Packet Tracer topology.



