# OWASP Top 10 (2021) Coverage

VulnScan's checks map to the following OWASP Top 10 categories. Each finding stored in the database carries its mapped category directly (`owaspCategory` field).

| OWASP Category | Checks | Check ID |
|---|---|---|
| **A02:2021 – Cryptographic Failures** | Weak hashing algorithm detection (MD5, SHA-1) | `SAST-HASH-001` |
| **A03:2021 – Injection** | SQL injection via string concatenation (static analysis) | `SAST-SQLI-001` |
| **A03:2021 – Injection** | Command injection via `Runtime.exec`/`ProcessBuilder` | `SAST-CMDI-001` |
| **A03:2021 – Injection** | Reflected XSS detection (live probing) | `WEB-XSS-001` |
| **A03:2021 – Injection** | SQL injection signal detection (live probing) | `WEB-SQLI-001` |
| **A05:2021 – Security Misconfiguration** | Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) | `WEB-HEADERS-001` |
| **A05:2021 – Security Misconfiguration** | Cookies missing Secure/HttpOnly flags | `WEB-COOKIES-001` |
| **A05:2021 – Security Misconfiguration** | Overly permissive CORS configuration | `WEB-CORS-001` |
| **A05:2021 – Security Misconfiguration** | Exposed sensitive files (`.env`, `.git/config`, backups) | `WEB-EXPOSED-001` |
| **A06:2021 – Vulnerable and Outdated Components** | Known CVEs in declared dependencies (via OSV.dev) | `SCA-001` |
| **A07:2021 – Identification and Authentication Failures** | Hardcoded credentials in Java variables | `SAST-CREDS-001` |
| **A07:2021 – Identification and Authentication Failures** | Hardcoded secrets (AWS/Stripe/GitHub tokens, generic high-entropy strings) | `SECRETS-001` |
| **A08:2021 – Software and Data Integrity Failures** | Insecure deserialization (`ObjectInputStream.readObject()`) | `SAST-DESERIAL-001` |

## Categories not covered

- **A01: Broken Access Control** — VulnScan's own API enforces this (JWT auth, per-user ownership checks on every resource), but the scanner doesn't currently test a *target* application for broken access control, that would require authenticated, multi-role crawling, a reasonable future extension.
- **A04: Insecure Design** — architectural, not something a scanner can detect from code or HTTP responses alone.
- **A09: Security Logging and Monitoring Failures** — not currently checked.
- **A10: Server-Side Request Forgery (SSRF)** — ironically, VulnScan *prevents* SSRF in its own crawler (see `SsrfGuard`), but doesn't yet test whether a *target* application is vulnerable to SSRF itself.

## Design boundary

Every check above is detection-only: it identifies a pattern or signal consistent with a vulnerability, but never attempts to confirm it by actually exploiting it (no data extraction, no auth bypass, no code execution). This is a deliberate scope boundary.