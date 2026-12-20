# Per-instance narrative (MANDATORY — v4.78)

When a finding has **more than one row** in `### Instances`, every instance must be actionable on its own: a developer can fix instance 3 without re-reading instances 1–2.

**Single instance (one row or no Instances table):** write one full Description, Impact, Remediation, and Vulnerable Code block — no `#### Instance 1` required.

**Impact Assessment (all findings, including N ≥ 2):** write **one finding-level** `### Impact Assessment` — 2–5 sentences naming the **combined** harm (assets, accounts, workflows). Do **not** use `#### Instance N` under Impact; instance-specific harm belongs in Description and Vulnerable Code. You may name the worst-case instance in prose without subheadings.

---

## Section order (unchanged)

`Description → Instances → Affected endpoints → Burp PoC → Vulnerable Code → Data Flow → Impact → Remediation → Severity Rationale`

---

## Multi-instance rules (N ≥ 2)

| Section | Required shape |
|---------|----------------|
| **Description** | One short **shared** paragraph (root cause + who abuses it). Then **`#### Instance N`** (N = 1…N): 2–4 sentences — method/path or file, what is missing, what this specific sink does, attacker outcome. **Every instance must cite at least one `repo/relative/path:line` (or `:start-end`) verified by Read** — never “lines 27–28” without the file path. |
| **Vulnerable Code Snippet** | **`#### Instance N — `path:line`** + fenced verbatim code for **that** instance’s source/sink (Read ±15 lines). Repeat for every instance. Optional **`#### Shared root cause`** once if all instances share one config line (e.g. `permitAll`). |
| **`### Instances` table** | Each row: numeric `#` column (for strict HTML), **File** column with `path:line`, optional **Call sites** column with additional `path:line` values. |
| **Impact Assessment** | **Finding-level only** (no `#### Instance N`): 2–5 sentences on overall confidentiality/integrity/availability/business harm across all instances. Worst instance may be named inline; severity rationale references exposure. |
| **Remediation** | Under `### Remediation`: **`#### Recommended fix`** (+ **`#### Instance N`** when needed), mandatory **`#### Bypass resistance`** (shared or per finding), **`#### Verification`** with bypass tests. **`#### Shared fix`** may alias Recommended fix when one control covers all instances. |

**Forbidden for N ≥ 2:**

- One vague Description/Remediation for many endpoints with only the Instances table as detail
- Per-instance `#### Instance N` blocks under **Impact** (use one holistic Impact paragraph instead)
- One vulnerable snippet for instance 1 only while the table lists 5 routes
- “Same as instance 1” without at least file:line and sink difference stated

---

## Templates (copy structure)

### Description (multi-instance excerpt)

```markdown
### Description

Spring Security’s `SecurityFilterChain` leaves all `/api/**` requests permitted without authentication (shared root cause at `SecurityConfig.java:29`). Any anonymous client can invoke the business handlers below.

#### Instance 1 — POST `/api/v1/imsBook`

Unauthenticated callers reach `ImsBookController.book()` at line 47. The handler creates merchant inventory records with no session or API-key check, allowing arbitrary catalog writes.

#### Instance 2 — POST `/api/v1/merchantCancel`

The same `permitAll` matcher exposes `MerchantCancelController.cancel()` at line 74, letting anyone trigger cancellation workflows for merchant IDs supplied in the JSON body.
```

### Vulnerable Code (multi-instance excerpt)

Use headings `### Vulnerable Code Snippet`, then `#### Shared root cause — file:lines` with one fenced Java block, then `#### Instance N — file:lines` with a fenced block per instance (verbatim from repo). Each instance block must include SOURCE/SINK comments on the taint lines.

### Impact (multi-instance excerpt)

```markdown
### Impact Assessment

Anonymous callers can corrupt merchant inventory and force cancellations across the exposed booking APIs. Together this enables fraudulent catalog data, revenue loss on legitimate bookings, and downstream settlement errors. The worst-case path is unauthenticated POST on cancel flows that skip merchant ownership checks.
```

### Remediation (multi-instance excerpt)

```markdown
### Remediation

#### Shared fix

In `SecurityConfig.java`, replace `anyRequest().permitAll()` with authenticated matchers; use `requestMatchers("/api/v1/imsBook", "/api/v1/merchantCancel").authenticated()` or role-based rules.

#### Instance 1

Keep `ImsBookController.book` but add `@PreAuthorize("hasRole('MERCHANT')")` and server-side merchant-id binding from the JWT subject, not the body.

#### Instance 2

Add idempotency + ownership check in `CancelService`: `merchantId` must match `SecurityContext` before `cancel()` mutates state.
```

---

## LEAK / secrets (multi-file)

Same pattern: **Instances** = one row per `file:line`. Per instance:

- **Description**: which secret type, which file, which consumer service
- **Vulnerable Code**: literal line(s) redacted
- **Impact** (one paragraph per finding): combined blast radius if multiple files leak
- **Remediation**: rotate + move to env/Vault for **that** file; shared rotation runbook in Shared fix if one key class

---

## Completeness & Residual Risk Register (mandatory cites)

Every **Residual** or **N/A** row in the Completeness & Residual Risk Register must include:

| Required | Example |
|----------|---------|
| **What was not verified** | BFF BOLA on `refundToPG` |
| **Why** | No server code in repo |
| **Evidence of consideration** | At least one `path:line` read (client call site or grep hit), or `spa-bff-surface-audit.md` catalog row |

**Forbidden:** `Residual — backend` with no file citation. **Forbidden:** marking A06 Covered (SCA is always Residual / out of scope).

---

## Agent workflow

1. After merging instances (`finding-instances.md`), count rows **N**.
2. If N ≥ 2, draft Description, Vulnerable Code, and Remediation using `#### Instance k`; draft **one** Impact section without instance subheadings.
3. `Read` each instance sink file; paste snippet — no paraphrase.
4. `--strict` HTML export counts `#### Instance` headings in Description, Vulnerable Code, and Remediation vs **N** — not under Impact (see `generate_html_report.py`).

---

## Token efficiency

- Shared root cause → **one** Shared paragraph + **one** shared code block; do not repeat identical config in every instance snippet.
- Instance subsections stay **short** but must include **path or file:line** and **distinct harm or sink**.
