# Blind SSRF audit (CWE-918) — mandatory when outbound HTTP exists

**Purpose:** Detect **blind** and **second-order blind** SSRF from code when the HTTP **response body is not returned** to the attacker (fire-and-forget, webhooks, workers, health checks, “ping URL”, PDF/screenshot jobs). Pattern scanners often miss these because there is no obvious “reflect URL in response” sink.

**Pair with:** `SSRF-ADJ-01` + **`SSRF-ADJ-01-BLIND`** in `precision-false-positive-adjudication.md`, `async-second-order-audit.md`, `bb-ssrf-egress-code-signals.md`, `dast-verification-flow.md`, `burp_poc_templates.md`.

**Lanes:** **Static** (primary) and **logical** (URL assembled across files / stored then fetched).

---

## Triggers (any match → run this audit)

```bash
rg -l "RestTemplate|WebClient|HttpClient|OkHttp|requests\.(get|post)|httpx\.|fetch\(|axios\.|got\(|urllib|aiohttp|open-uri|Net::HTTP|Http::|curl_exec|file_get_contents\s*\(\s*\$|URL\.openConnection|ManagedChannel" \
  --glob "**/*.{java,kt,go,py,js,ts,rb,php,cs}" -g '!node_modules/**' -g '!**/test/**'
```

No outbound HTTP in first-party code → mark **N/A** in scan attestation.

---

## What counts as blind SSRF (code)

| Pattern | Code signals | Why blind |
|---------|--------------|-----------|
| **Fire-and-forget** | `.subscribe()`, `@Async`, `executor.submit`, `queue.add`, “fire and forget” comment, no use of response body | Attacker does not see response |
| **Status-only** | Only `response.getStatusCode()`, `err != nil`, log line; body discarded | No reflected content |
| **Side-effect sink** | Write to DB/cache from status; increment metric; trigger next job | OOB / timing may still prove |
| **Webhook / callback worker** | Stored `callbackUrl` / `webhook` fetched in consumer (**SSRF-BB-005**) | Second-order blind |
| **Health / SSRF ping** | `pingUserUrl`, `verifyEndpoint`, import preview | Often internal-only |
| **Headless / PDF** | Navigate/fetch URL; PDF saved to disk/S3 not returned | **SSRF-BB-007** |

**Not blind:** response body (or fragment) returned to the user in HTTP/HTML/API — use normal SSRF trace + DAST; still apply **SSRF-ADJ-01**.

---

## Mandatory code questions (every outbound candidate)

Answer in trace notes before any `VULN-*` SSRF row:

| # | Question | If YES |
|---|----------|--------|
| B1 | Does attacker control **scheme, host, or port** (full URL or authority)? | Continue (**SSRF-ADJ-01** A) |
| B2 | Is the response body (or error body) **returned to the attacker** on the same request path? | **Not blind** — standard SSRF path |
| B3 | Is request **async** or in a **worker** after user stores URL? | Label **second-order blind**; cite store + fetch |
| B4 | Is there **effective** authority control (§1 SSRF in `effective-controls-catalogue.md`)? | Appendix A **G3** |
| B5 | Can the process **egress** to the public internet or cloud metadata (not a fully isolated sandbox with no DNS)? | If no egress at all → **Residual** only, not Firm TP |
| B6 | Is verification **OOB-only** (Collaborator / canary)? | **Firm** from code OK; **Confirmed** only after OOB hit or approved metadata probe |

---

## G0–G5 for blind SSRF

| Gate | Blind-specific pass |
|------|---------------------|
| **G1** | Attacker-controlled URL authority reaches sink |
| **G2** | Reachable from HTTP/API/job that attacker can trigger |
| **G3** | No effective allowlist + DNS pin + redirect re-check |
| **G4** | **Practical exploit does not require seeing the response body** — OOB callback, cloud metadata write, internal admin action triggered by GET, port scan via timing (document technique). **Do not fail G4** solely because the handler ignores `body`. |
| **G5** | Note: verification may need Collaborator; list in Assumptions |

**Confidence:**

| Level | When |
|-------|------|
| **Firm** | G1–G5 pass; blind pattern proven in code; Burp PoC uses Collaborator/canary URL |
| **Confirmed** | OOB interaction observed (Burp Collaborator, canary log) **or** approved safe metadata probe with evidence |
| **Tentative** | Authority trace incomplete — Appendix A after fail-open, not silent drop |

---

## Code grep hints (after Read — not TP from grep alone)

```bash
rg -n "getStatusCode|statusCode|\.status\)|response\.code\(\)|without reading|discard|ignore.*body|void\s+\w+.*fetch|@Async|CompletableFuture\.runAsync|\.subscribe\(\)" \
  --glob "**/*.{java,kt,js,ts,py,go}" -g '!node_modules/**'
rg -n "webhook|callbackUrl|callback_url|notifyUrl|pingUrl|healthCheckUrl|previewUrl|avatarUrl|iconUrl" -i \
  --glob "**/*.{java,kt,js,ts,py,go,php}" -g '!node_modules/**'
```

---

## DAST / PoC (mandatory for HTTP SSRF findings)

1. **Always** craft Burp request per `dast-verification-flow.md` with payload URL:
   - `https://[BURP_COLLABORATOR_OR_CONTROLLED_CANARY]/blind-ssrf-[FINDING-ID]`
2. For **blind** findings, PoC table must include row **Verification technique: OOB DNS/HTTP callback**.
3. **Do not** use `169.254.169.254` / `metadata.google.internal` without **explicit user approval** (`burp_poc_templates.md`).
4. If user approves curl and Collaborator unavailable: document **Not Verified — blind; OOB recommended**.

---

## Reporting

- **Title suffix** optional: `(Blind SSRF)` when B2 is NO.
- **Impact:** internal port scan, cloud credential theft (if metadata reachable), access to admin panels on localhost, pivot to internal services.
- **Classification:** `Lane: Static` unless URL built across trust boundaries (`Lane: Logical`).
- Checklist row: map to taxonomy **SSRF — blind** (`taxonomy-master-checklist.md`).

---

## Relationship to SSRF-ADJ-01

Run **SSRF-ADJ-01** first for authority. Then **SSRF-ADJ-01-BLIND** for G4/confidence when response is not reflected.