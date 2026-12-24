
---

## Findings, Verification & Evidence

### 1. Authorized 802.1X Handshake (`WIFI-PC` → `AP1` → `SRV1`)
* **Control:** `AP1` configured for **WPA2-Enterprise (`AES`)** forwarding authentication requests to `SRV1` (`192.168.10.10:1645`, shared secret `labradius123`). `SRV1` configured with **Allow EAP-MD5** enabled and user `adminlab`.
* **Action:** Connected `WIFI-PC` to `CORP-8021X` using `adminlab` (verified invalid password failed to associate first), then pinged `SRV1` (`192.168.10.10`).
* **Result:** Dashed wireless link established between `WIFI-PC` and `AP1`, and `ping 192.168.10.10` succeeded (`Sent = 4, Received = 4, Lost = 0, 0% loss`, `10ms`–`26ms`, `TTL=128`) while wired `ADMIN-PC` remained blocked (orange dot) on `SW1 Fa0/3`. *(Note: the `169.254.179.74` APIPA output visible above the ping occurred before re-applying static IP `192.168.10.30`.)*
* **SY0-701 Takeaway:** Confirms the three-party IEEE 802.1X model—the **Supplicant** (`WIFI-PC`) never talks directly to the **Authentication Server** (`SRV1`); the **Authenticator** (`AP1`) relays credentials over RADIUS and opens access only after `Access-Accept`.

![Authorized wireless 802.1X login and passing ping to SRV1](./screenshots/02-dot1x-auth-success.png)

---

### 2. Unauthenticated Wired Port Blocking (`SW1 Fa0/3` in `auto`)
* **Control:** Enabled `dot1x system-auth-control`, `dot1x pae authenticator`, and `authentication port-control auto` strictly on `Fa0/3` (`ADMIN-PC`), leaving `Fa0/1` (`R1`), `Fa0/2` (`SRV1`), and `Fa0/4` (`AP1`) unrestricted.
* **Action:** Bounced `Fa0/3` (`shutdown` / `no shutdown`) back to `up / up`, waited for link convergence, and ran `ping 192.168.10.10` twice from `ADMIN-PC`.
* **Result:** Although Layer 1/2 link state returned to `up`, `SW1` kept `Fa0/3` unauthorized (orange indicator) and dropped 100% of traffic (`Sent = 4, Received = 0, Lost = 4, 100% loss` across both runs).
* **SY0-701 Takeaway:** Prevents rogue laptops or unauthorized devices plugged into wall jacks from reaching the LAN—even when they configure a valid static IP (`192.168.10.20`).

![Unauthenticated wired port blocking on SW1 Fa0/3](./screenshots/02-dot1x-fail-unauth.png)

---

### 3. Enforced (`auto`) vs. Open Bypass Comparison
* **Control:** Tested removing `authentication port-control auto` on `SW1 Fa0/3` to simulate `force-authorized` (unauthenticated bypass) behavior.
* **Action:** Ran `ping 192.168.10.10` from `ADMIN-PC` before and immediately after `no authentication port-control auto`.
* **Result:** Under `auto`, all 4 ICMP packets timed out (`100% loss`). Once `auto` was removed, `ADMIN-PC` immediately received replies (`bytes=32 time<=1ms TTL=128`). `authentication port-control auto` and `dot1x pae authenticator` were restored and saved with `write memory` after capture.
* **SY0-701 Takeaway:** Leaving a switch port unrestricted (or in `force-authorized`) bypasses NAC entirely. Production deployments keep user-facing ports locked in `auto` and use `force-unauthorized` (or `shutdown`) only on intentionally disabled ports.

![SW1 Fa0/3 blocked in auto vs open bypass](./screenshots/02-dot1x-port-states.png)

---

## Troubleshooting & Real-World Notes
* **Initial Cable Swap Caught:** `SRV1` was initially wired to locked `Fa0/3` (orange dot) and `ADMIN-PC` to unlocked `Fa0/2`, blocking RADIUS traffic until swapped (`SRV1` → `Fa0/2`, `ADMIN-PC` → `Fa0/3`).
* **Packet Tracer vs. Real Catalyst IOS 15.0:**
  * `PC-PT` lacks a wired 802.1X supplicant GUI in this build, so live EAP-MD5 authentication was validated over `WRT300N` + `Laptop-PT` (`WPC300N`). Real enterprise endpoints use Windows Wired AutoConfig or `wpa_supplicant`.
  * `show dot1x`, `show authentication sessions`, `dot1x port-control auto`, `force-authorized`, and `force-unauthorized` are omitted in this simulator build. On real Catalyst hardware, `force-unauthorized` keeps Layer 1 `up` while ignoring EAP frames (distinct from `shutdown`, which drops Layer 1), and `show authentication sessions` inspects live port authorization states.
