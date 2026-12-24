# VulnScan

[![CI](https://github.com/Faizan-Rather/vulnscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Faizan-Rather/vulnscan/actions/workflows/ci.yml)

A full-stack security vulnerability scanner. Upload a project's source code or point it at a website you own, and VulnScan checks for known CVEs in dependencies, hardcoded secrets, dangerous code patterns, and common web misconfigurations, then shows the results in a dashboard with severity breakdowns and risk scoring.

**Live demo:** [https://scanvuln.netlify.app](https://scanvuln.netlify.app)
**Backend API:** [https://vulnscan-ogpq.onrender.com](https://vulnscan-ogpq.onrender.com) (note: free-tier hosting, the backend sleeps after 15 minutes of inactivity and takes 30-60 seconds to wake up on the first request)

## What it checks

**Dependency vulnerabilities (SCA)**
Parses `pom.xml` and `package.json`, queries the OSV.dev vulnerability database for known CVEs in each declared library, and reports severity with upgrade guidance.

**Hardcoded secrets**
Scans all text files for known credential formats (AWS keys, Stripe keys, GitHub tokens) and generic high-entropy strings, using Shannon entropy to reduce false positives.

**Static analysis (SAST)**
Parses Java source with JavaParser and flags: SQL built with string concatenation, weak hashing (MD5/SHA-1), hardcoded credentials in variables, command injection via `Runtime.exec`/`ProcessBuilder`, and insecure deserialization (`readObject()`).

**Website scanning (DAST)**
Crawls a verified website and checks for: missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), cookies missing Secure/HttpOnly flags, overly permissive CORS, exposed sensitive files (`.env`, `.git/config`), and reflected XSS/SQL injection signals.

## Security by design

- **SSRF protection:** every outbound request (crawling, verification, probing) is checked against private/internal IP ranges and the cloud metadata endpoint before it's sent.
- **Domain ownership verification:** a website can't be scanned until its owner proves control by hosting a generated token at a specific path, the same pattern used by Google Search Console and SSL certificate authorities.
- **Safe zip extraction:** uploaded archives are checked for path traversal (zip-slip) and size limits before extraction.

## Architecture

```
React (Vite) ──REST + JWT──> Spring Boot API ──> MySQL
                                   │
                                   ├── Async scan runner (ScanRunner)
                                   └── Pluggable checks (SecurityCheck interface)
                                        ├── Dependency (OSV.dev)
                                        ├── Secrets (regex + entropy)
                                        ├── SAST (JavaParser)
                                        └── Web/DAST (SSRF-guarded crawler)
```

Every scanner is a Spring bean implementing one interface (`SecurityCheck`), discovered automatically by the scan runner. Adding a new check means writing one class, nothing else changes.

## Tech stack

- **Backend:** Java 21, Spring Boot 3, Spring Security (JWT), Spring Data JPA, Flyway, MySQL
- **Frontend:** React, Vite, React Router, Axios
- **Testing:** JUnit 5, AssertJ, GitHub Actions CI
- **Deployment:** Render (backend, Docker), Netlify (frontend), Aiven (managed MySQL)

## Running it locally

```bash
# Backend
cd backend
./mvnw spring-boot:run
# requires a local MySQL database named `vulnscan`; see application.yml for connection defaults

# Frontend
cd frontend
npm install
npm run dev
```

## Testing

```bash
cd backend
./mvnw clean test
```

20 automated tests cover the secrets scanner and all 5 SAST checks. See `docs/owasp-mapping.md` for how each check maps to the OWASP Top 10.

## A note on scope

Every check here is detection-only. VulnScan identifies patterns that indicate a vulnerability (a missing header, a known-vulnerable library version, code that matches a dangerous pattern) but never attempts to exploit what it finds, extract real data, or confirm a vulnerability by actually triggering it. This is a deliberate boundary, not a limitation of what was technically possible to build.