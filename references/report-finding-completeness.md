# Report Finding Completeness (MANDATORY)

Every **Detailed Findings** entry (VULN, AUTH, CVE, IAC, LEAK) **must** include the sections below before handoff. Abbreviated table-only or bullet-only write-ups are **invalid** — they produce empty Remediation panels in HTML.

---

## Required sections (every finding)

| Section | Required | Notes |
|---------|----------|-------|
| `### Classification` | Yes | **Severity**, **AI Verdict**, **Exploitable**, Type, CWE, OWASP, **Source (full path)**, **Sink (full path)** — primary/worst instance when multi-instance |
| `### Instances` | **Yes when N>1** | Per-instance Source + Sink — see **`finding-instances.md`**. Forbidden to emit duplicate finding IDs for the same root cause. |
| `### Location & Data Flow` or `### Location Summary` | Yes | Full repo-relative paths with line numbers |
| `### Description` | Yes | **3–6 issue-specific sentences**: actor, entry point/input, missing control, source→sink behavior, exploit result, preconditions |
| **`### Assumptions`** | **Yes (v4.15)** | G5 gate — table or bullets; see `finding-templates.md` |
| **`### Vulnerable Code Snippet`** | **Yes** | Real code from repo — source + sink lines; see `report-vulnerable-code-dataflow.md` |
| **`### Data Flow Trace`** | **Yes** | Full source → sink ASCII box + simplified flow; not optional for taint findings |
| `### Burp Suite PoC` or `### Live Verification` | Yes for HTTP | **AUTH-NNN:** PoC **mandatory even when Not Verified**; write `Burp PoC: N/A — [reason]` only for non-HTTP |
| `Secret Type` in Classification | Yes for secrets | Per `secret-type-labels.md` — e.g. GitHub PAT, AWS key, RabbitMQ password |
| `### Impact Assessment` | Yes | **2–5 issue-specific prose sentences** naming exact assets/actions and applicable CIA/business harm; no generic one-liners or CIA table |
| **`### Remediation`** | **Yes — never omit** | Repo-specific fix location + secure pattern + all-instance coverage + regression verification; see templates below |

**Completion gate (Phase 4):** Before `generate_html_report.py`, grep the report:

```bash
MD="${MD:-$(python3 ~/.cursor/skills/ai-security-reviewer/scripts/derive_report_name.py)_security_report.md}"
FINDINGS=$(rg -c "^## \[(CRITICAL|HIGH|MEDIUM|LOW)\]" "$MD" | awk -F: '{s+=$2} END {print s+0}')
DESC=$(rg -c "^### Description" "$MD" | awk -F: '{s+=$2} END {print s+0}')
IMP=$(rg -c "^### Impact Assessment" "$MD" | awk -F: '{s+=$2} END {print s+0}')
REM=$(rg -c "^### Remediation" "$MD" | awk -F: '{s+=$2} END {print s+0}')
VC=$(rg -c "^### Vulnerable Code Snippet" "$MD" | awk -F: '{s+=$2} END {print s+0}')
DF=$(rg -c "^### Data Flow Trace" "$MD" | awk -F: '{s+=$2} END {print s+0}')
AS=$(rg -c "^### Assumptions" "$MD" | awk -F: '{s+=$2} END {print s+0}')
# FINDINGS must equal DESC, IMP, REM, VC, DF, and AS.
# Counts prove presence only; generate_html_report.py --strict enforces narrative quality.
# Exploitable enum check — see report-finding-field-consistency.md
rg "^\| \*\*Exploitable\*\*" "$MD" | rg -v "\| Yes \||\| No \||\| Hardening \|"
```

If any count differs → add missing sections before HTML export. See **`report-vulnerable-code-dataflow.md`** for snippet and trace templates.

---

## Master Findings Register (legacy — use Verification Register)

**Superseded by `## Security Findings Verification Register`** in v4.12. If both exist, HTML uses the Verification Register.

One row per finding — see **`references/report-findings-verification-register.md`**.

| ID | Severity | Category | Source (full path) | Sink (full path) | Exploitable | AI Verdict | Verification Status | DAST Status | PoC |

---

## Remediation section templates

### Code / route findings (VULN, most AUTH)

**Minimum:** name the exact fix location; explain the primary control at the **enforcement point**; provide **BEFORE** / **AFTER** code or an equally precise repository-specific change; cover every instance; **`#### Bypass resistance`** (≥2 named bypasses closed); **`#### Verification`** with regression + bypass negative tests. See **`bypass-resistant-remediation.md`**.

```markdown
### Remediation

#### Recommended fix

**BEFORE (Vulnerable):**
```javascript
// file.js — lines X–Y
// vulnerable code
```

**AFTER (Secure):**
```javascript
// file.js — fixed pattern on router prefix / shared helper
```

#### Bypass resistance

Naive per-route checks are bypassed via sibling routes registered on the same router without middleware — mounting `checkLoginStatus` on the `/api/v1` router closes all methods and paths under that prefix. Attackers cannot skip auth with trailing slashes or alternate verbs because the matcher is prefix-based and default-deny applies above this mount.

#### Verification

1. Integration test: prior PoC payload returns 401 before handler.
2. Bypass tests: `GET /api/v1/foo/`, `POST /api/v1//foo`, and unauthenticated batch route must all return 401.

#### Defense in depth

1. Allowlist outbound hosts in shared helper (SSRF class sibling)
```

### Dependency / SCA advisory

Dependency-CVE/SCA findings are out of scope for this skill. Do not add an SCA section or `SCA-NNN` finding. Advisory-only dependency issues belong in the Residual register; first-party vulnerable usage with a normal source-to-sink trace may be reported as VULN.

### AUTH-only (missing middleware)

**Burp PoC required** whether Verified or Not Verified. **Severity** from `severity-calibration.md` — Not Verified does not imply Medium.

```markdown
### Remediation

Add middleware to match neighboring protected routes:

```javascript
app.get('/path', user.checkLoginStatus, aclClient.userinit, handler, error);
```

Document if intentionally public; enforce rate limiting + minimal response schema.
```

### IaC (IAC-NNN)

```markdown
### Remediation

**BEFORE:**
```nginx
more_set_headers X-Frame-Options "ALLOW-FROM *.example.com";
```

**AFTER:**
```nginx
add_header Content-Security-Policy "frame-ancestors 'self'" always;
add_header X-Frame-Options "SAMEORIGIN" always;
```
```

### Dependency upgrade note

```markdown
### Remediation

Dependency upgrades are advisory-only unless tied to first-party vulnerable usage. Use a dedicated SCA scanner for package CVEs.
3. Re-run CVE reachability checks
```

### When remediation is in prose only

Do **not** bury fix advice in Description or table rows. Move it under **`### Remediation`**. Prose-only remediation still must name the exact file/component, secure behavior, all affected instances, and regression verification.

---

## Anti-patterns (cause empty HTML Remediation panel)

| Anti-pattern | Example | Fix |
|--------------|---------|-----|
| Table-only finding | `\| Route \| POST /addmoney \|` with fix in last table cell | Add full `### Remediation` |
| Fix in Description | "Validate req.body.url against allowlist" in Description only | Duplicate under Remediation + code |
| Code only in Description | Vulnerable `request(url)` inline in Description | Move to `### Vulnerable Code Snippet` |
| Placeholder data flow | `[Full stack trace as shown above]` | Paste actual ASCII trace from SKILL.md |
| Missing ### header | `Build URLs server-side...` as plain paragraph | Prefix `### Remediation` |
| AUTH block without Remediation | AUTH-002 metrics section ends after Impact | Add Remediation with nginx/middleware fix |
| Generic Description | “This endpoint is vulnerable to IDOR.” | Name actor A/B, route/object ID, missing ownership condition, and resulting cross-tenant read/write |
| Generic Impact | “This could lead to data loss.” | Name the records/fields/actions and concrete business consequence |
| Generic Remediation | “Validate input and add authentication.” | Name file/helper, secure pattern, `#### Bypass resistance`, regression + bypass tests |
| Cosmetic fix only | Block one PoC string | Fix at enforcement layer; document closed alternate paths per `bypass-resistant-remediation.md` |

---

## HTML export

`generate_html_report.py` reads **`### Vulnerable Code Snippet`**, **`### Data Flow Trace`**, and **`### Remediation`** as dedicated panels. Do not bury snippet or trace only in Description.

---

## Live verification cross-reference

Findings with HTTP surface must document verification in **Burp Suite PoC** or **Live Verification (Burp MCP / curl)** — see `curl-dast-fallback.md` when Burp MCP unavailable.
