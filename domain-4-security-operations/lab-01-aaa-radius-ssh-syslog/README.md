# Lab 01: AAA, RADIUS, SSH v2 Hardening, NTP & Centralized Syslog

- **Date:** 2026-12-23
- **Environment:** Cisco Packet Tracer (`2911`, `2960-24TT`, `Server-PT`, `PC-PT`)
- **SY0-701 Alignment:** Domain 4.1 (Baselines & Hardening), Domain 4.4 (Monitoring & Logging), Domain 4.6 (IAM)

## Summary

Built a segmented management-plane lab on `192.168.10.0/24` replacing cleartext Telnet with SSH v2.0, enforcing centralized RADIUS authentication with local fallback, shutting down unused switch ports, and synchronizing Syslog timestamps with NTP.

## Topology & IP Plan

| Device | Model | Interface | IP Address | Subnet Mask | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| R1 | 2911 | GigabitEthernet0/0 | 192.168.10.1 | 255.255.255.0 | Gateway, SSH v2 target, AAA client |
| SW1 | 2960-24TT | Vlan1 | 192.168.10.2 | 255.255.255.0 | Unused-port hardening, Syslog source |
| SRV1 | Server-PT | FastEthernet0 | 192.168.10.10 | 255.255.255.0 | RADIUS, NTP & Syslog server |
| ADMIN-PC | PC-PT | FastEthernet0 | 192.168.10.20 | 255.255.255.0 | Admin workstation (SSH/Telnet test) |

![Lab 01 Topology](./screenshots/01-topology.png)

## Control 1: SSH v2.0 Enforcement & Unused Port Hardening (Obj. 4.1)

- **Configuration:** Generated a 2048-bit RSA key (`ip domain-name lab.local`, `crypto key generate rsa`, `ip ssh version 2`), restricted `line vty 0 4` to `transport input ssh`, and shut down unused ports `FastEthernet0/5 - 24` (`UNUSED-HARDENED`) on `SW1`.
- **Verification:** `show ip ssh` confirmed `SSH Enabled - version 2.0` (`Authentication timeout: 120 secs; Authentication retries: 3`). `ssh -l adminlab 192.168.10.1` opened `R1>`, while `telnet 192.168.10.1` returned `[Connection to 192.168.10.1 closed by foreign host]`.
- **Real-World Use:** Production networks restrict SSH to jump hosts/management VLANs, use Ed25519 or RSA >= 2048 keys, and pair `shutdown` with blackhole VLANs and 802.1X NAC.

![SSH Allowed vs Telnet Refused](./screenshots/02-ssh-vs-telnet.png)

## Control 2: Centralized AAA via RADIUS with Local Fallback (Obj. 4.6)

- **Configuration:** Enabled `aaa new-model`, created local fallback `backupadmin` (privilege 15) and `enable secret`, pointed `R1` to `SRV1` (`radius-server host 192.168.10.10 auth-port 1812 key labradius123`), and applied `aaa authentication login default group radius local` plus `aaa accounting exec default start-stop group radius`.
- **Verification:** `adminlab` (not stored locally on `R1`) authenticated over both console and SSH via `SRV1`, landing in User EXEC (`R1>`) before escalating to `R1#` with the separate `enable secret`.
- **Real-World Use:** Enterprises centralize logins through ISE, ClearPass, or FreeRADIUS with MFA (and typically TACACS+ on TCP 49 for full-payload encryption and per-command auditing).

## Control 3: NTP-Synchronized Centralized Syslog (Obj. 4.4)

- **Configuration:** Pointed both `R1` and `SW1` to `ntp server 192.168.10.10`, added `service timestamps log datetime msec`, and forwarded logs via `logging 192.168.10.10` (UDP 514).
- **Verification:** `SRV1` captured `%SYS-5-CONFIG_I` and `%SYS-6-LOGGINGHOST_STARTSTOP` messages from `192.168.10.2`, jumping from default unsynced `03.01.1993` timestamps to `12.23.2026` once NTP synchronized.
- **Real-World Use:** Forwarded logs ship over Syslog TLS (TCP 6514) into a SIEM (Splunk, Microsoft Sentinel, Wazuh) with authenticated Stratum 1/2 NTP so incident timelines line up.

![NTP-Synced Syslog Events](./screenshots/03-syslog-ntp.png)

## Key Commands Applied

```cisco
! R1 (2911)
ip domain-name lab.local
enable secret LabEnable123!
username backupadmin privilege 15 secret BackupPass123!
crypto key generate rsa
ip ssh version 2
aaa new-model
radius-server host 192.168.10.10 auth-port 1812 key labradius123
aaa authentication login default group radius local
aaa accounting exec default start-stop group radius
line vty 0 4
 transport input ssh
 login authentication default
exit
ntp server 192.168.10.10
service timestamps log datetime msec
logging 192.168.10.10

! SW1 (2960-24TT)
ntp server 192.168.10.10
service timestamps log datetime msec
logging 192.168.10.10
interface range FastEthernet0/5 - 24
 shutdown
 description UNUSED-HARDENED
exit
```

## Troubleshooting & Packet Tracer Notes

| Issue | Root Cause | Fix |
| :--- | :--- | :--- |
| Initial pings to `.1` / `.2` timed out | `ADMIN-PC` `FastEthernet0` still set to `0.0.0.0` | Set static `192.168.10.20/24`, gateway `192.168.10.1` |
| `ip ssh version 2` fell back to SSH `1.5` | Default RSA key was `512` bits (`< 768` min) | Regenerated `2048`-bit key; verified `version 2.0` |
| `acct-port 1813` rejected on `radius-server host` | Unsupported inline syntax in Packet Tracer IOS | Omitted inline `acct-port`; kept `auth-port 1812` |
| `logging trap informational` rejected | Unsupported keyword on this IOS build | Omitted; severity-6 logs still sent by default |

## Artifacts & Hygiene

- Files: [lab-01-aaa-ssh-syslog.pkt](./lab-01-aaa-ssh-syslog.pkt) | [show-run-r1.txt](./show-run-r1.txt) | [show-run-sw1.txt](./show-run-sw1.txt)
- Credentials (`adminlab`, `backupadmin`, `labradius123`) are disposable lab-only placeholders for an isolated topology.
