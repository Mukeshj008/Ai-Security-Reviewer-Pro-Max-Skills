# Finding recall gate (G11 — v4.77 — mandatory before report)

**Purpose:** **Inventory coverage (G1)** proves every file was opened; it does **not** prove every **HTTP method**, **webhook**, **fail-open verify\***, or **ops script** was adjudicated. Past reviews missed true positives when agents:

- Finished `next_read_batch.py` with bulk `--ack` without analyzing batches
- Published **one finding per root cause** but omitted **routes/instances** from the report
- Prioritized P0 paths only and never closed the **per-method auth worksheet**
- Treated “same architecture (no global filter)” as done without listing **each sensitive endpoint**

**G11 closes the gap between file coverage and finding recall.**

Enforced by `scripts/check_coverage_gate.py` when `status: complete`.

---

## Memory field

In `scan-session-memory.md`:

```yaml
## Finding recall (v4.77)
http_route_inventory: pending | complete
sensitive_route_verdicts: pending | complete
failopen_trust_sweep: pending | complete | na
ops_script_sweep: pending | complete | na
candidate_ledger_closed: pending | complete
finding_recall_gate: pending | complete
```

`finding_recall_gate: complete` only when **all** sibling fields are `complete` or justified `na`.

---

## Required artifacts

| Artifact | When |
|----------|------|
| `.security-review/http-route-inventory.md` | Every in-repo HTTP handler method (see Step 1) |
| `.security-review/sensitive-route-verdicts.md` | Every **sensitive** row from inventory has a verdict (Step 2) |
| `.security-review/candidate-ledger.md` | Every candidate from Steps 1–4 closed (Step 5) |

Optional helper (after BATCH_EMPTY):

```bash
python3 ~/.cursor/skills/ai-security-reviewer/scripts/build_http_route_inventory.py
```

---

## Step 1 — HTTP route inventory (100%, not a sample)

Run **after** `BATCH_EMPTY` and **before** writing Detailed Findings.

### JAX-RS / Dropwizard / Jersey (Java)

```bash
rg -n '@(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s' --glob '**/*.java' \
  --glob '!**/test/**' service/ src/ 2>/dev/null
rg -n '^\s*@Path\(' --glob '**/*Resource*.java' --glob '**/*Controller*.java'
```

Build **one row per handler method** (class-level `@Path` + method `@Path` + HTTP verb).

### Spring / others

Follow `per-method-auth-audit.md` Step 1.

### Worksheet columns

| Class | Method | HTTP | Full path | Auth in handler? | Sensitive? |
|-------|--------|------|-----------|------------------|------------|

**Sensitive** = account/ledger/payment/KYC/PDF/subscription/callback/debug/collections/freeze/waiver/limit/block/admin/audit.

Save as `http-route-inventory.md`. Row count must match inventory (no “representative sample” language).

---

## Step 2 — Sensitive route verdicts (no silent drops)

For **every** row where `Sensitive? = yes`:

Assign exactly one:

| Verdict | Action |
|---------|--------|
| **Finding** | Promoted to AUTH/VULN/LEAK/IAC with instance row + Appendix D row |
| **Appendix A FP** | G0–G5 false positive with cited gate |
| **Residual** | Named reason (gateway-only, not deployed, etc.) |

Forbidden:

- Leaving sensitive unauthenticated routes **only** mentioned in prose under another finding **without** an **Instances** / **Affected endpoints** row
- Marking `bfla_route_matrix: complete` with an “excerpt” table

Save verdicts in `sensitive-route-verdicts.md` (copy sensitive rows + verdict + finding ID or ADJ reason).

---

## Step 3 — Fail-open & callback sweep (logical lane)

When `trust_integrity_failopen` is not `na`, **Read** every site from `trust-integrity-failopen-audit.md` plus:

| Pattern | Hunt |
|---------|------|
| `validateRequest` / `verify.*` commented or `return true` | Callback forgery |
| `validateAuthorization` returns `TRUE` without check | Lender OTP bypass |
| Optional second factor (`if (token != null)`) | Debit without passcode |
| Separate callback namespaces | `/transact/repay` **and** `/v1/callback/subscription/*` **and** partner callbacks — **one finding each root cause**, instances for each path |

Add candidates to ledger; close in Step 5.

---

## Step 4 — Ops / scripts / non-HTTP (inventory paths)

For every `scripts/**`, `docker/**`, shell in inventory:

| Signal | Verdict |
|--------|---------|
| SQL string concat with file/user input | VULN or Appendix A after G2 trace |
| Committed credentials in script | LEAK instance or credential inventory |

`ops_script_sweep: na` only when inventory has **zero** shell/scripts.

---

## Step 5 — Candidate ledger closure (G4 + G11)

Every row in `candidate-ledger.md` ends as:

- Firm/Confirmed → report checklist + Detailed Finding (with instances)
- Appendix A → ≥3 sentence ADJ cite
- Residual → Completeness register

**Merge rule (`finding-instances.md`):** merging is allowed; **hiding** is not. If Opus-style enumeration would list 8 routes and you merge to AUTH-001, **all 8** must appear in `### Instances` and `### Affected endpoints`.

---

## Step 6 — Dedup vs miss (anti-patterns)

| Anti-pattern | Fix |
|--------------|-----|
| “Same as AUTH-006” for `/v5/user/ndc` without instance row | Add instance or AUTH-008 |
| Only `/debug` in report, not `/transact/interest/waiver` | Step 2 verdict |
| Subscription callback folded into repay finding | Separate instance or VULN/AUTH ID |
| CKYC GET by id + upload folded under “KYC” without paths | Instance table |

---

## Report hooks

- **Appendix D** — full unauthenticated inventory, not “high risk excerpt”
- **Scan Attestation** — `Finding recall (G11): complete; routes enumerated: N; sensitive verdicts: N; ledger closed: yes`
- **Researcher pass** — explicitly tag findings discovered in Step 2–3

---

## Relationship to other gates

| Gate | G11 adds |
|------|----------|
| G1 files | Per-file ≠ per-route |
| G9 BFLA matrix | Matrix must be **complete**, not excerpt |
| G10 hypotheses | Each open hypothesis on a **named route** from inventory |

Do not set `status: complete` until G11 passes.