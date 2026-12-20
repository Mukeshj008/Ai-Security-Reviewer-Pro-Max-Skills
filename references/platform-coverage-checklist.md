# Platform Security Checklist — Skill Coverage Map

Maps the **API / Web / Android / iOS / Cross-platform / Manual** checklist to ai-security-reviewer checks.  
Use for **agent attestation** (internal). **v4.15:** Optional **Appendix I** in user report still supported (HTML suppresses); prefer platform gaps noted in **Scan Attestation Summary** N/A rows.

**New deep-dive refs (v4.15+):** `idor-bola-audit.md`, `jwt-deep-test.md`, `business-logic-abuse-checklist.md`, `mobile-sast-manifest.md`, `protocol-scans-graphql-ws-grpc.md`, **`deeplink-audit.md` (v4.29)**, **`mobile-sast-audit.md` (v4.30 static mobile)**.

**Legend:** Full = automated in skill · Partial = supplemental rg / DAST sample · Manual = G1–G5 + human · Gap = not in skill yet · N/A = stack not present

---

## 1. API Security (SAST + DAST)

### Authentication

| Check | SAST | DAST | Skill coverage | Check IDs |
|-------|------|------|----------------|-----------|
| Hardcoded API keys | ✓ | — | **Full** | SAST-SECRET-06, SAST-OG-10 |
| Hardcoded JWT secrets | ✓ | — | **Full** | SAST-SECRET-08 |
| Weak JWT alg (None/HS256) | ✓ | — | **Partial** | extended §3.8 + manual decode |
| Missing token expiry | ✓ | — | **Partial** | manual-code-review |
| Weak password storage | ✓ | — | **Partial** | SAST-OG-16, extended §3.4 |
| Static service credentials | ✓ | — | **Full** | SAST-SECRET-07 |
| Credentials in source | ✓ | — | **Full** | SAST-SECRET-01…12 |
| Missing MFA | — | ✓ | **Manual** | route auth + manual |
| Insecure OAuth flow | ✓ | ✓ | **Partial** | SAST-OG-22, burp open redirect |
| Missing refresh token validation | ✓ | ✓ | **Partial** | manual + DAST-AUTH-PROBE |
| JWT tampering | — | ✓ | **Partial** | Burp PoC templates; not auto-fuzz all claims |
| Expired token acceptance | — | ✓ | **Partial** | DAST manual |
| Signature bypass | — | ✓ | **Gap** | Document Manual in Appendix I |
| Token replay | — | ✓ | **Partial** | manual |
| Session fixation | ✓ | ✓ | **Full** | SAST-EXT-04 |
| Brute force login | — | ✓ | **Manual** | DAST + manual |
| Weak password policy | — | ✓ | **Manual** | extended §3.5 |
| MFA bypass | — | ✓ | **Manual** | — |
| Password reset flaws | — | ✓ | **Manual** | — |
| Account enumeration | — | ✓ | **Partial** | DAST error diff manual |

### Authorization

| Check | SAST | DAST | Skill coverage | Check IDs |
|-------|------|------|----------------|-----------|
| Missing ownership validation | ✓ | ✓ | **Partial** | route_auth_audit, extended §4 IDOR |
| Missing RBAC | ✓ | ✓ | **Partial** | SAST-OG-12, route auth |
| Missing ABAC | ✓ | — | **Partial** | `policy-engine-authz-audit.md` when Casbin/Oso/Cerbos/Pundit/DRF/RLS |
| Insecure role comparison | ✓ | — | **Partial** | rg + manual |
| Client-side authz | ✓ | ✓ | **Partial** | SAST-OG-12 |
| BOLA/IDOR | — | ✓ | **Partial** | extended §4, Burp |
| BFLA | — | ✓ | **Partial** | route auth |
| Horizontal/vertical priv esc | — | ✓ | **Partial** | DAST manual |
| Forced browsing | — | ✓ | **Partial** | AUTH audit |
| Admin endpoint access | — | ✓ | **Partial** | Burp on discovered hosts |

### Input validation

| Check | SAST | DAST | Skill coverage |
|-------|------|------|----------------|
| SQLi / NoSQL / LDAP / XPath / OS cmd / CRLF / SSTI / XML / deserialization / ReDoS | ✓ | ✓ | **Full/Partial** | SAST-OG-03,18,25,28, INJ-*, extended §1 |

### Sensitive data

| Check | SAST | DAST | Skill coverage |
|-------|------|------|----------------|
| Logging secrets / hardcoded secrets / weak crypto / missing encryption | ✓ | — | **Full/Partial** | SAST-SECRET, SAST-OG-07, LEAK-* |
| Sensitive fields in response / PAN / JWT exposure / verbose errors / stack traces | — | ✓ | **Full/Partial** | SAST-LEAK-*, DAST manual |

### API-specific

| Check | SAST | DAST | Skill coverage |
|-------|------|------|----------------|
| Rate limiting logic | ✓ | ✓ | **Partial** | manual + DAST |
| API version validation | ✓ | — | **Partial** | API-BB / `bb-api-critical`, BB-RX version registry |
| Mass assignment / schema validation / pagination | ✓ | ✓ | **Partial** | SAST-OG-19, extended, AUTH-BB-008 |
| GraphQL introspection/batching | — | ✓ | **Partial** | `protocol-scans-graphql-ws-grpc.md`, GQL-BATCH-ADJ-01 |
| gRPC / tRPC per-RPC authZ | ✓ | — | **Partial** | `rpc-authz-matrix.md` |
| Swagger/Actuator exposure | — | ✓ | **Partial** | iac + burp host discovery |

### SSRF

| Check | SAST | DAST | Skill coverage |
|-------|------|------|----------------|
| User-controlled URL fetch / missing allowlist | ✓ | ✓ | **Full/Partial** | SAST-OG-26, extended §7, SSRF-BB-001…015, Burp SSRF templates |
| Non-HTTP schemes / gRPC dial / cloud endpoint SSRF | ✓ | — | **Partial** | SSRF-BB-011…014, lang packs L09 |
| Blind SSRF (no response reflection) | ✓ | ✓ | **Partial** | `blind-ssrf-audit.md`, SSRF-ADJ-01-BLIND, OOB Burp PoC |

### Misconfiguration

| Check | SAST | DAST | Skill coverage |
|-------|------|------|----------------|
| Debug enabled / default creds / missing middleware | ✓ | ✓ | **Full/Partial** | SAST-OG-01, IAC-*, DAST headers |

---

## 2. Web Application

| Domain | Skill coverage | Notes |
|--------|----------------|-------|
| Auth (CSRF, session, brute force) | **Full/Partial** | SAST-OG-05, EXT-04, route auth |
| Authz / IDOR | **Partial** | extended §4 |
| Injection (XSS/SQLi/CMD/SSTI) | **Full** | INJ-*, OG-06,25,03 |
| File upload | **Partial** | extended §5 — run when upload handlers exist |
| Security headers (CSP, HSTS, XFO) | **Partial** | TAX-CONFIG, DAST header probe manual |
| Business logic | **Manual** | TAX-LOGIC — not reliable via SAST/DAST alone |

---

## 3. Android / 4. iOS

| Domain | Skill coverage | Notes |
|--------|----------------|-------|
| Storage / crypto / exported components / WebView / TLS | **Full (static)** | **`mobile-sast-audit.md`** + MOB-01…26 |
| Deep links / App Links / Universal Links / session-in-URL | **Full when triggered** | **`deeplink-audit.md`** + MOB-09…11 |
| ATS / cleartext / network_security_config | **Full** | MOB-06, MOB-17, MOB-18 |
| Exported Activities / Receivers / Providers / Services | **Full** | MOB-12…16 |
| On-device sensitive data (prefs/DB/files/backup) | **Full** | MOB-19…24 |
| TAX-MOBILE (general) | **Full (static)** | Runtime Frida/MITM Residual |
| MITM / Frida / runtime | **Residual** | Not required for static findings |

**Gap:** Interactive runtime (Frida unpinning demos, live MITM) remains Residual in static-only mode — still publish static findings with adb reproduction steps.

---

## 5. Cross-platform (all apps)

| Check | Skill coverage | Check IDs |
|-------|----------------|-----------|
| Secrets scanning | **Full** | SAST-SECRET-01…12 |
| Dependency CVE / OSV | **Out of scope (v4.65)** | — (Residual register only) |
| IaC misconfig | **Full** | IAC-* |
| Container config | **Partial** | IAC-DOCKER when Dockerfile present (source review only; image CVE scanning removed) |
| CI/CD secrets | **Partial** | IAC-CI-*, SAST-SECRET |
| Rate limiting / DoS / smuggling / cache poison / CORS / clickjacking | **Partial/Manual** | EXT-02 smuggling, TAX-CONFIG, DAST manual |

---

## 6. Manual-only (document in Appendix I)

Business logic, fraud, race conditions, payment bypass, OTP bypass, subscription abuse, authorization chaining, inventory abuse — **Manual** per TAX-LOGIC. Skill records PASS/FINDING after manual review, not automated rg alone.

---

## Appendix I template (add to reports)

| Checklist group | Items | Full | Partial | Manual | Gap | N/A (this repo) |
|-----------------|-------|------|---------|--------|-----|-----------------|
| API Auth | 19 | 6 | 8 | 4 | 1 | — |
| API Authz | 10 | 0 | 8 | 2 | 0 | — |
| Web Injection | 10 | 8 | 2 | 0 | 0 | varies |
| Android | 20+ | 0 | 0 | 0 | 0 | N/A static site |
| iOS | 15+ | 0 | 0 | 0 | 0 | N/A |
| Manual-only | 12 | — | — | 12 | 0 | documented |

Fill per project after Phase 1f + stack detection.
