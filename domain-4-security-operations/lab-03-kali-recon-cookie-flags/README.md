# Lab 03: Local Nmap Recon & HTTP Cookie/Header Hardening

- **Date:** December 25, 2026
- **Environment:** Dell Latitude 5300 (Kali Linux), Docker (`bkimminich/juice-shop` bound strictly to `127.0.0.1:3000`), Nmap 7.993, `curl`, Burp Suite Community Edition v2026.11.2 + FoxyProxy (`127.0.0.1:8080`)
- **SY0-701 Alignment:** Domain 4 — Objective 4.1 (Security Techniques & Hardening / CIS Benchmarks) & Objective 4.3 (Vulnerability Management & Scanning)

## Summary
Performed uncredentialed dynamic reconnaissance (DAST) against local OWASP Juice Shop (`127.0.0.1:3000`) to fingerprint the running service, audit HTTP response security headers against CIS Benchmarks baselines, and inspect authentication/session cookie handling in Burp Suite Repeater.

## Findings

### 1. Service Fingerprinting & Exposed HTTP Methods
- **Command:** `nmap -sV -sC -p 3000 127.0.0.1`
- **Observation:** Port `3000/tcp` reported `open ppp?` (unrecognized signature despite returning HTTP/1.1 data). The `HTTPOptions` probe returned `204 No Content` with `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE`.
- **Remediation:** Never rely solely on Nmap port-table guesses—inspect banners manually. Restrict allowed HTTP methods (`OPTIONS` / `PUT` / `PATCH` / `DELETE`) where unnecessary and replace wildcard CORS (`*`) with an explicit allowlist of trusted origins.

![Nmap service and script scan on 127.0.0.1:3000](./screenshots/03-nmap-juice-shop.png)

### 2. HTTP Security Header Audit (`GET /`)
- **Command:** `curl -i -s http://127.0.0.1:3000/ | head -n 25`
- **Observation:** Baseline headers `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Permissions-Policy: payment=(self)` were present. However, `Access-Control-Allow-Origin: *` was overly permissive, and both `Strict-Transport-Security` (HSTS) and `Content-Security-Policy` (CSP) were missing. No `Set-Cookie` header was returned on `/`.
- **Remediation:** Align web server responses with **CIS Benchmarks** hardening baselines: enforce TLS with `Strict-Transport-Security`, deploy a restrictive `Content-Security-Policy` to limit XSS impact, and remove wildcard CORS.

![curl HTTP response header inspection on root endpoint](./screenshots/03-curl-headers.png)

### 3. Auth Endpoint Header & Cookie Flag Review (`POST /rest/user/login`)
- **Endpoint:** `POST /rest/user/login` (`127.0.0.1:3000` via Burp Suite Repeater)
- **Observation:** Failed authentication returned `401 Unauthorized` (`Invalid email or password.`) with no `Set-Cookie` header, while still exposing `Access-Control-Allow-Origin: *` and omitting HSTS and CSP. Request line 12 confirmed client cookies (`language`, `welcomebanner_status`, `cookieconsent_status`, `continueCode`) are managed without `Secure`, `HttpOnly`, or `SameSite` attributes.
- **Remediation:** Set `Secure` (HTTPS-only transport), `HttpOnly` (block JavaScript access to reduce XSS token theft), and `SameSite=Lax` or `Strict` (mitigate CSRF) on all session/state cookies. Tighten CORS policies on authentication endpoints.

![Burp Suite Repeater response headers on POST /rest/user/login](./screenshots/03-burp-repeater-headers.png)
