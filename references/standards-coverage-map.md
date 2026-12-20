# Standards Coverage Map + Completeness & Residual Risk Register (MANDATORY)

**Purpose:** Guarantee that **no known vulnerability class is left unconsidered**, and that **anything code-only mode cannot verify is explicitly registered** — never silently missed.

This is the **completeness backbone** of the skill. The 94-check matrix is *implementation*; this file is the *coverage contract* against authoritative 2025/2026 taxonomies.

> **Honest scope:** No reviewer (human or AI) can guarantee zero missed vulnerabilities — it is undecidable in the general case, and business-logic/design flaws require domain context. The goal here is **completeness of consideration** (every known class is examined) and **transparency of gaps** (every un-verifiable area is registered), not an impossible "zero-miss" claim.

---

## How to use (mandatory each review)

First read `scan-modes.md`. Sweep only the active lane(s). A class that belongs only to a lane that was not selected is not PASS and is not silently skipped; mark it `N/A — other scan lane not selected`.

1. **Sweep** every row of every taxonomy table below that belongs to the active lane(s) against the target code.
2. For each active row decide: **Covered** (checklist/researcher finding or PASS with evidence), **N/A** (stack/feature absent or other scan lane not selected — justify), or **Residual** (cannot verify in this mode/environment — register it).
3. Publish the **Completeness & Residual Risk Register** (template at end) in the report so the reader sees exactly what was and was not verifiable.
4. Any **Residual** row that is high-impact must be called out in **Top Structural Risks**.

---

## 1. OWASP Top 10 — 2021

| ID | Category | Primary coverage | Notes |
|----|----------|------------------|-------|
| A01 | Broken Access Control | `route_auth_audit.md`, `idor-bola-audit.md`, **`spa-bff-surface-audit.md`** (client API/BOLA), researcher pass | SPA-only: BFF authz = Residual unless client surface walked |
| A02 | Cryptographic Failures | `secrets-patterns.md`, SAST-OG-07/16, crypto review, **`mobile-sast-audit.md`** (weak crypto / plaintext device storage) | Weak hash/cipher/IV, hardcoded keys |
| A03 | Injection | Active `lang-packs/*.md` L01–L08 (SQL/cmd/SSTI/XSS), `xml-security-audit.md`, `injection-deep-scan.md` **only** when no lang pack | XSS/DOM: `frontend-browser.md`, SAST-EXT-12 sanitizer asymmetry; **no in-repo SQL** → N/A with evidence |
| A04 | Insecure Design | `security-architect.md` Top 3, `deeplink-audit.md`, `iframe-postmessage-audit.md`, `llm-ai-security-audit.md`, trust-boundary notes in `scanner-blind-spots.md` | Design flaws need attacker story; publish only when Firm/Confirmed |
| A05 | Security Misconfiguration | `iac-misconfig-scan.md`, config review, CORS/filter review, **mobile ATS/cleartext/exported IPC** | Source/config only; mobile when present |
| A06 | Vulnerable and Outdated Components | **Out of scope (SCA/CVE)** — never mark Covered | Always **Residual — not in skill scope** unless user adds a separate SCA engagement |
| A07 | Identification & Auth Failures | `jwt-deep-test.md`, auth interceptor review, session checks, **`deeplink-audit.md`**, **mobile exported login bypass** | |
| A08 | Software & Data Integrity Failures | Deserialization (SAST-OG-15), **JNDI/Log4Shell SAST-EXT-03 (CWE-917)**, **CI-01 workflow injection**, **SIG-01/SIG-02 signature verification**, update integrity | Library-side gadgets = Residual |
| A09 | Security Logging & Monitoring Failures | `frontend-stacktrace-leaks.md`, log review (ASVS V16) | Often Manual |
| A10 | SSRF | SAST-OG-26, outbound-fetch trace (SSRF-ADJ-01) | Open Redirect = SAST-OG-22 (distinct) |

---

## 2. OWASP API Security Top 10 — 2023

| ID | Category | Primary coverage |
|----|----------|------------------|
| API1 | Broken Object Level Authorization (BOLA) | `idor-bola-audit.md` + dual-session DAST |
| API2 | Broken Authentication | `jwt-deep-test.md`, `route_auth_audit.md` |
| API3 | Broken Object Property Level Authorization (mass assignment / excessive data) | Researcher pass + response-shape review |
| API4 | Unrestricted Resource Consumption | Rate-limit / pagination review (ASVS V2/V4) — often Manual |
| API5 | Broken Function Level Authorization (BFLA) | Admin-vs-user route audit |
| API6 | Unrestricted Access to Sensitive Business Flows | `business-logic-abuse-checklist.md` |
| API7 | Server Side Request Forgery | SAST-OG-26 |
| API8 | Security Misconfiguration | `iac-misconfig-scan.md`, headers/CORS |
| API9 | Improper Inventory Management | Shadow/debug/ops endpoint hunt (researcher pass) |
| API10 | Unsafe Consumption of APIs | Outbound-trust review; library CVEs = **Residual** |

---

## 3. CWE Top 25 — 2024 (most dangerous weaknesses)

| CWE | Name | Coverage |
|-----|------|----------|
| CWE-79 | Cross-site Scripting | SAST-INJ-XSS, SAST-OG-06 |
| CWE-787 / 125 / 119 | Memory OOB write/read/bounds | **N/A for JVM/Node/managed** — register if native C/C++/Rust present |
| CWE-89 | SQL Injection | SAST-OG-25, SAST-INJ-* |
| CWE-352 | CSRF | SAST-OG-05 |
| CWE-22 | Path Traversal | SAST-OG-24 + **SAST-EXT-13** `file-upload-path-traversal-audit.md` |
| CWE-78 / 77 | OS / Command Injection | SAST-OG-03, SAST-INJ-CMD |
| CWE-416 / 476 / 190 | Use-after-free / NULL deref / Integer overflow | **N/A for managed runtimes** — register for native |
| CWE-862 / 863 / 306 | Missing / Incorrect Authorization, Missing Auth for Critical Function | `route_auth_audit.md`, researcher pass |
| CWE-434 | Unrestricted File Upload | **SAST-EXT-13** `file-upload-path-traversal-audit.md` + ASVS V5 |
| CWE-94 | Code Injection | SAST-OG-02, SAST-INJ-RCE |
| CWE-20 | Improper Input Validation | ASVS V1/V2 review |
| CWE-287 / 269 | Improper Authentication / Privilege Mgmt | auth + role review |
| CWE-502 | Deserialization of Untrusted Data | SAST-OG-15 |
| CWE-200 | Sensitive Info Exposure | SAST-LEAK-*, SAST-OG-21 |
| CWE-918 | SSRF | SAST-OG-26 |
| CWE-798 | Hardcoded Credentials | SAST-SECRET-*, `secrets-patterns.md` |
| CWE-400 | Uncontrolled Resource Consumption | DoS/ReDoS review (SAST-OG-09) |

### Supplementary CWEs (outside CWE Top 25 but must be swept — `additional_vulns.md`)

| CWE | Name | Coverage |
|-----|------|----------|
| CWE-917 | Expression Language / JNDI Injection (Log4Shell) | SAST-EXT-03, `additional_vulns.md` §4, CVE-override rule |
| CWE-444 | HTTP Request Smuggling (CL/TE desync) | SAST-EXT-02, `additional_vulns.md` §3 |
| CWE-1333 | ReDoS (catastrophic backtracking) | SAST-EXT-05, SAST-OG-09, `additional_vulns.md` §6 |
| CWE-776 | XML Entity Expansion (Billion Laughs) | SAST-EXT-06, SAST-INJ-XXE |
| CWE-409 | Decompression Bomb (Zip/Tar) | SAST-EXT-07, `additional_vulns.md` §6 |
| CWE-501 | Trust Boundary Violation (request→session) | SAST-EXT-01, `additional_vulns.md` §2 |
| CWE-384 | Session Fixation | SAST-EXT-04, `additional_vulns.md` §5 |
| CWE-209 | Information Exposure via Error/Stack Trace | SAST-LEAK-*, `additional_vulns.md` §1 |
| CWE-524 | Web Cache Poisoning / Deception | **SAST-EXT-08**, `cache-poisoning-audit.md` (cache configs + unkeyed reflected input, code-detectable) |
| CWE-749 | Exposed Dangerous Method (JS bridge) | **SAST-EXT-09**, `jsbridge-audit.md` (`dsbridge`/`addJavascriptInterface` without validation) |
| CWE-367 | Race Condition (TOCTOU) | **SAST-EXT-10** heuristic, `senior-researcher.md` LOG-07 + check-then-act `rg` |
| CWE-915 | Mass Assignment | **SAST-EXT-11** heuristic, lang-pack sinks (`Object.assign(entity, req.body)` without allowlist) |
| CWE-22/23/36/59/409/434 | Path traversal, Zip Slip, symlink, archive bomb, upload | **SAST-EXT-13**, `file-upload-path-traversal-audit.md` (U1–U12 upload checklist, bypass table, CSPT, image/doc processors) |
| CWE-640/203/204/208/620/308 | Reset poisoning, token lifecycle, enumeration, timing compare, identity change, MFA bypass | **SAST-EXT-14**, `auth-flow-audit.md` |
| CWE-639/732/285 (storage) | Pre-signed URLs, public ACL, Firebase rules, Supabase RLS | **SAST-EXT-15**, `cloud-storage-baas-audit.md` |
| CWE-1236/93/150/235 + SSRF/LFI via renderer | CSV injection, email header injection, HTML→PDF/headless, LaTeX, HPP | **SAST-EXT-16**, `output-generation-injection-audit.md` |
| CWE-1021 | Clickjacking | `frontend-browser.md` § Clickjacking |
| — | Electron renderer / IPC | `frontend-browser.md` § Electron |
| — | GraphQL alias/batch brute force | **SAST-PROTO-GL-05**, `protocol-scans-graphql-ws-grpc.md` |

---

## 4. OWASP ASVS 5.0 (May 2025) — 17 chapters (completeness sweep)

Walk each chapter; treat as a checklist of *control areas* that must each get a Covered / N/A / Residual verdict.

| Chapter | Area | Coverage anchor |
|---------|------|-----------------|
| V1 | Encoding & Sanitization | injection/XSS manifests |
| V2 | Validation & Business Logic | input validation + `business-logic-abuse-checklist.md` |
| V3 | Web Frontend Security | headers, cookies, CSP, CORS review |
| V4 | API & Web Service | `route_auth_audit.md`, `protocol-scans-graphql-ws-grpc.md` |
| V5 | File Handling | upload/path review (CWE-434/22) |
| V6 | Authentication | auth interceptor/session review |
| V7 | Session Management | session/cookie/timeout review + **`deeplink-audit.md`** (session/token in deep links) when triggered |
| V8 | Authorization | `idor-bola-audit.md`, BFLA |
| V9 | Self-contained Tokens | `jwt-deep-test.md` |
| V10 | OAuth & OIDC | OAuth flow review when present + deep-link `redirect_uri` / magic-link handlers (`deeplink-audit.md`) |
| V11 | Cryptography | crypto + key review |
| V12 | Secure Communication | TLS/transport config review |
| V13 | Configuration | `iac-misconfig-scan.md`, config secrets |
| V14 | Data Protection | PII/data-at-rest/in-transit review |
| V15 | Secure Coding & Architecture | `security-architect.md`; dependency hygiene = **Residual** in code-only mode |
| V16 | Security Logging & Error Handling | log/error-leak review |
| V17 | WebRTC | N/A unless WebRTC present |

---

## 5. OWASP Top 10 for LLM Applications — 2025 (run only if the target is an LLM/GenAI app — `llm-ai-security-audit.md`)

| ID | Category | When to apply |
|----|----------|---------------|
| LLM01 | Prompt Injection | App passes untrusted text into an LLM prompt |
| LLM02 | Sensitive Information Disclosure | LLM can echo secrets/PII |
| LLM03 | Supply Chain | model/plugin provenance — often Residual |
| LLM04 | Data & Model Poisoning | training/RAG ingestion paths |
| LLM05 | Improper Output Handling | LLM output → sink (XSS/SQL/exec) |
| LLM06 | Excessive Agency | tool/function-calling scope |
| LLM07 | System Prompt Leakage | system prompt exposure |
| LLM08 | Vector & Embedding Weaknesses | RAG/vector store access control |
| LLM09 | Misinformation | over-reliance on unverified output |
| LLM10 | Unbounded Consumption | token/cost DoS |

If the target is **not** an LLM app, mark this whole section **N/A** in the register (one line).

---

## 6. OWASP Top 10 for Business Logic Abuse — 2025 (`business-logic-security-pack.md`, logical lane)

| ID | Category | Mapped skill coverage |
|----|----------|-----------------------|
| BLA1 | Action Limit Overrun | `BUS-11`, `BUS-13`, `BL-OPS-63`, `BL-RES-44` |
| BLA2 | Concurrent Workflow Order Bypass | `LOG-05`, `LOG-07`, `BL-SM-15`, `BL-SM-19` |
| BLA3 | Object State Manipulation | `LOG-04`, `BL-DAT-57`, `BL-SM-13` |
| BLA4 | Malicious Logic Loop | `BL-OPS-65`, `BL-REW-31` (circular referral / recursive graph) |
| BLA5 | Artifact Lifetime Exploitation | `auth-flow-audit.md` A2/A8, `BL-RES-43`, `BL-LIFE-24/30` |
| BLA6 | Missing Transition Validation | `BUS-08`, `BL-SM-12`, `BL-SM-13`, `BL-SM-16` |
| BLA7 | Resource Quota Violation | `BUS-13`, `BL-RES-44`, `BL-OPS-63/68` |
| BLA8 | Internal State Disclosure | `auth-flow-audit.md` A6, `LOG-11` |
| BLA9 | Broken Access Control | `LOG-01/02/03`, `BL-SM-18`, `BL-LIFE-21/23/26` |
| BLA10 | Shadow Function Abuse | `LOG-14/15`, `BUS-10` |

If the repo has no server/workflow logic (e.g. static marketing site), mark BLA **N/A** in the register; in `static`-only mode, mark **N/A — other scan lane not selected**.

---

## 7. Completeness & Residual Risk Register (MANDATORY report section)

Publish this in `security_report.md` (after Scan Attestation Summary). It is how the skill proves it did not **silently** miss anything.

```markdown
## Completeness & Residual Risk Register

| Standard | Area | Status | Evidence / Reason |
|----------|------|--------|-------------------|
| OWASP 2021 | A01 Broken Access Control | Covered | AUTH-001, VULN-002 |
| OWASP 2021 | A06 Vulnerable Components | **Residual — not assessed** | Dependency/CVE scanning disabled (code-only mode). Recommend separate SCA run. |
| OWASP API 2023 | API4 Resource Consumption | Residual — partial | No rate-limit config found; runtime not tested (no reachable host) |
| ASVS 5.0 | V12 Secure Communication | Residual | TLS terminated at gateway, out of repo scope |
| CWE Top 25 | CWE-787 OOB Write | N/A | Managed runtime (JVM), no native code |
| LLM 2025 | All | N/A | Not an LLM application |
| Mobile / MASVS | ATS, exported IPC, on-device storage | Covered \| N/A \| Residual | `mobile-sast-audit.md` when mobile present; Frida/MITM = Residual (static-only) |
| DAST | Live exploit verification | Residual | No reachable host resolved; findings are Code/Config confirmed only |

**Residual ≠ safe.** Each Residual row is an area that requires additional tooling, environment, or scope to confirm. High-impact Residual rows are escalated to Top Structural Risks.
```

### Rules

- **Every** authoritative section above (1–6) must produce at least a summary verdict in the register — no taxonomy may be omitted.
- Use **Residual — not assessed** (not "PASS") whenever a class is out of the current mode/scope (e.g., dependency CVEs in code-only mode). Calling an unassessed area "PASS" is a reporting defect.
- If the target stack makes a class impossible (managed-memory runtime vs CWE-787), mark **N/A** with the reason.
- Reconcile: register sections ↔ Scan Attestation Summary counts ↔ Detailed Findings IDs.
